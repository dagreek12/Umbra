# Launching the Umbra testnet

This is the runbook for going from the devnet on your laptop to a public test network of independent computers. Once the testnet has run for a while and been audited, follow **MAINNET.md** to start the main network.

## What the software does

| Area | What's built |
|---|---|
| Peer-to-peer networking | TCP links with a post-quantum handshake: ephemeral ML-KEM-768, ML-DSA-65 node identities, then AES-256-GCM frames. Also gossip, peer exchange, rate limits, and nodes behind home routers. |
| Consensus and finality | Byzantine-fault-tolerant consensus (the Tendermint algorithm), weighted by stake. A block is final once validators with more than 2/3 of the stake sign it. If less than 2/3 is online, the chain halts rather than forks. |
| Block database | An append-only block log with an index, crash repair, and a state snapshot every 200 blocks, so a restart replays only the recent blocks. |
| Light wallets | Customer apps keep only verified headers, a few hundred KB. Each header is checked against its validator signatures. Balances, stakes and webhosts are read with Merkle proofs against the state root. |
| Downtime penalties | A validator that signs fewer than 50% of the blocks in a 100-block window loses 0.1% of its stake and is jailed for 600 blocks. It can then send an unjail transaction. All of these rules are adjustable in the genesis. |
| Double-sign slashing | Signing two conflicting votes costs 5% of the stake behind them, and the validator is removed. Coins it took out of its stake at the height of the votes or later pay the same 5% (1.0.0, `unstake-wait`). |
| Unstaking | Coins taken out of a stake return to the balance after 21 days: 453,600 blocks, set in the genesis (1.0.0, `unstake-wait`; 30 blocks on a network that hasn't switched it on). The wallet shows how much is waiting and when the first of it returns. |
| System-wide VPN | **Linux and macOS:**<br>• When a chance tunnel opens, the computer's traffic goes through that webhost over WireGuard.<br>• Umbra's own links, and every payment that shows the wallet's address, stay outside the tunnel (0.6.2).<br>• WireGuard's pre-shared key comes from the tunnel's ML-KEM secret.<br>• An optional kill switch blocks the internet between tunnels.<br>• A small root helper, installed once with the admin password, does the switching.<br>• Webhost servers run the WireGuard and NAT side.<br><br>**Windows (1.12.0):** the same, with WireGuard for Windows and a helper that runs as a service. |
| Public API and explorer | A read-only HTTP API on any node. The website shows live height, block time, stake, reserve, webhosts, latest blocks and validators. |
| Reward split | Each block's 2 UMB is split, 60% to the validator who made it and 40% to a webhost pool. Every hour the pool is paid to webhosts by signed customer receipts. Each customer wallet holding 100+ UMB counts once, split across the webhosts it used. Webhost nodes submit receipts automatically. |
| Founder vesting | Part of the founder allocation can be locked in the genesis, unlocking linearly over time. |
| Launch tools | `keygen.js`, `make-genesis.js`, `verify-genesis.js`, the headless `node.js`, systemd units, a Dockerfile, a Caddyfile, and the VPN helper installers. |

The tests are `npm test` (25 checks, then 22 feature checks) and `npm run test:network` (27 checks), plus `npm run test:vpn` (13 checks) and `npm run test:zk` (32 checks, private payments). The network test starts real nodes on localhost and covers:
* consensus,
* private payments between nodes, from a light wallet and from the command-line wallet, with nodes that lie to the light wallet, and a node that joins late and catches up on those blocks,
* one validator down,
* half the validators down, where the chain must halt,
* recovery,
* light-wallet sync and proofs,
* the faucet,
* the WireGuard VPN handshake, with both ends deriving the same pre-shared key,
* the kill switch,
* a webhost being paid from the pool for a real customer receipt,
* the public API,
* slashing,
* a wrong-genesis node being refused,
* a forged commit being rejected.

The VPN tests check every WireGuard command and config the helper and server produce. Bringing up a real WireGuard interface needs real machines, which is step 7 below.

---

## 1. Get the seed servers

Rent 3–4 small Linux servers (1 vCPU, 1–2 GB RAM, Ubuntu 24.04), using at least two providers. That is enough for a quiet network; a network that runs at its limits wants validators with 4 cores (see "Throughput"), and so does one that switches private payments on with the default room for them. On each one:
* Install Node 22.
* Install WireGuard and iptables: `sudo apt install wireguard-tools iptables`.
* Open TCP 7447, for the network.
* Open UDP 51820, for VPN clients.
* Give it a DNS name, such as `seed1.yourdomain.org`.

## 2. Make the keys

Each operator runs this on their own machine. The founder uses an offline machine:

```bash
node scripts/keygen.js --out keys/<name>
```

Each operator keeps `founder.keystore.json` secret and sends only `public.json`. For a first testnet you can generate one key per seed server yourself.

## 3. Build and check the genesis

1. Copy `launch-kit/testnet/ceremony.testnet.json` to `ceremony.json` and fill it in.
2. Build and check it:

```bash
node scripts/make-genesis.js --config ceremony.json --out genesis.json
node scripts/verify-genesis.js genesis.json
```

3. Send `genesis.json` to every operator. Each operator runs `verify-genesis.js genesis.json --expect <hash>`.

`make-genesis.js` writes into the genesis what the network keeps for good: the block limits, every rule of this release that is not experimental (`features`), the 21 days that unstaked coins wait (`unbondingBlocks`), and a state tree of a million buckets (`stateTreeBits`: 20). `verify-genesis.js` prints them and warns about a genesis that lacks one.

## 4. Start the seeds

On each server:
1. Copy the `founder-app` folder to `/opt/umbra`, then run `npm install --omit=dev`.
2. Put `genesis.json` in `/etc/umbra/`.
3. Put that server's own keystore in `/var/lib/umbra/`.
4. Pick a unit file:
   * `deploy/umbra-webhost.service` for webhosts. It offers the system VPN and runs as root, because WireGuard and NAT need it.
   * `deploy/umbra-node.service` for plain validators.
5. Follow the instructions at the top of the unit file, and set `--seeds` to the other servers.

Then start it:

```bash
sudo systemctl enable --now umbra-webhost     # or umbra-node
journalctl -u umbra-webhost -f
```

Expect to see, in this order:
1. "Connected to peer … post-quantum handshake ok"
2. "System VPN server up on UDP 51820"
3. "Block #1 …"

Blocks are made while validators with more than 2/3 of the stake are online. With 4 equal validators, 3 must be up.

**Faucet:** on one seed, add `--faucet 1000` to give out test coins. Then send that seed's wallet a supply of coins from the founder wallet.

**Public API:** on one seed, add `--api-port 8080 --api-host 127.0.0.1`, then put `deploy/Caddyfile` in front of it for HTTPS. Set the website's `API_URL` to that address.

## 4b. Hide webhosts behind Apache2 (recommended)

Each webhost can look like an ordinary website. Apache2 serves a real site over HTTPS on port 443 and passes only WebSocket requests on a secret path to the Umbra node. Everything else on the server, including someone visiting the secret path in a browser, gets the site's normal pages or a normal 404. VPN traffic rides inside that same HTTPS connection, so the server needs no other open ports for customers.

You need a domain whose DNS A record points at the server. Then, on the server:

```bash
cd ~/Umbra/founder-app
sudo bash deploy/apache/setup-apache-webhost.sh host1.example.com you@example.com
```

The script installs Apache2 and a free Let's Encrypt certificate, writes the site, and prints two things:

1. Flags to add to this server's node, for example
   `--ws-listen 127.0.0.1:7443 --ws-path /assets/3f9c... --public-url wss://host1.example.com/assets/3f9c...`
   (in `deploy/umbra-webhost.service` they are already in the `ExecStart` line; replace the placeholders).
2. A seed for `network.json`: `"seeds": ["wss://host1.example.com/assets/3f9c..."]`. Wallets and apps accept `wss://` seeds alongside plain `host:port` ones.

Replace `/var/www/<domain>/index.html` with real content: a site that has nothing on it looks less like a real site.

3. Register the webhost from the node's wallet folder so wallets can use it as a VPN (it needs 100,000 UMB staked; 10,000 UMB once the `webhost-stake-10k` rule is on, 2,000 UMB once `webhost-stake-2k` is; `status` shows which):
   `./umbra-wallet register-webhost wss://host1.example.com/assets/3f9c... --vpn-port 51820 --data <node data folder>`
   The address becomes public on the chain, so wallets find it, but so can a prober. To keep the secret path private, register `host1.example.com:443` instead and share the `wss://` address only through `network.json` or `vpn on --via`.

Command-line wallets use these webhosts automatically. `umbra-wallet webhosts` lists them, and `umbra-wallet vpn on --via wss://...` picks one. See the wallet's README.

After that you can close UDP 51820 in the firewall: the WireGuard packets are carried inside the encrypted link. The tunnel's AllowedIPs exclude the webhost's own address, so the link itself never loops back into the tunnel.

What this does and doesn't hide:
- Your provider sees HTTPS to a website with a valid certificate, on port 443, and Apache's own responses to any probe.
- Someone who knows the secret path can connect and find the Umbra handshake behind it. Keep the path in `network.json` files rather than on public pages.
- Node's TLS handshake doesn't look exactly like a browser's, so a provider who fingerprints TLS clients could tell it apart from Chrome.
- Volume and timing are visible: a long, busy HTTPS session to one small website stands out over time. Decoy traffic (next section) and many webhosts help.

## Decoy traffic and what your provider sees

The app's Mesh page has a "What your ISP can see" panel, and the website has the same calculator. The model is:

- Decoys needed per hour = real page visits seen × target ÷ (1 − target)
- Data = decoys × the median page size, 2.36 MB on mobile (HTTP Archive, July 2025)

At 30 pages an hour with nothing tunnelled, keeping 90% of visible visits as decoys takes about 270 decoy visits an hour: about 0.67 GB an hour, or 5.3 GB over an 8-hour day. Reaching 99% takes about 2,970 an hour (about 7 GB an hour), which is why the better route to full hiding is the system VPN with the kill switch: real visits then don't appear as site visits at all, for about 11% tunnel overhead. The decoy intensity setting runs about 30, 120 or 360 visits an hour; each visit fetches the page and its images, scripts and styles, like a browser does.

## Traffic map on the website

Each validator and webhost sends a signed traffic summary once a minute: bytes sent and received, VPN tunnel bytes, and bytes per peer country. Wallets never report. Add `--region <country code>` to a node's flags to place it on the map (optional). The website's API node serves the totals at `/api/traffic`. See the website's README.

## Throughput

Measured with `tools/loadtest.js` on the default network settings, using real ML-DSA and ML-KEM. Each transaction entered the network at one node, in its own frame, as a wallet sends it. Everything ran on one 2-core test machine (Intel Xeon 2.1 GHz), load generator included, so the two cores are the limit here.

| | First version | Now |
|---|---|---|
| One validator, wallets on ML-DSA-44 | | **5,751 tx/s** steady (blocks of 21,000 to 24,600) |
| One validator, wallets on ML-DSA-65 (default) | 141 tx/s | **4,724 tx/s** steady (best block 5,375/s) |
| Batch payments, 100 recipients each | | **12,500 payments/s** |
| CPU per transaction per validator | 1.32 ms | **0.22 ms** (ML-DSA-44), **0.29 ms** (ML-DSA-65) |
| Bytes each validator receives per payment | 18,818 | 2,559 (ML-DSA-44), 3,464 (ML-DSA-65), **107** in a batch |

Reproduce with `node tools/loadtest.js --validators 1 --senders 2500 --per 40 --rate 6200 --sig ml-dsa-44 --verbose` (or `--rate 5200` without `--sig`). Add `--features standard` for a test network with the rules and the state tree a new network has: 1.0.0 measured 5,948 and 4,774 tx/s that way on the same machine (0.21 and 0.27 ms of CPU per transaction), which is the same within what one run differs from the next.

Per ML-DSA-65 transaction, a validator spends about 170 µs checking the signature, on OpenSSL's thread pool across its cores, and about 100 µs on its main thread. A 4-core validator therefore has room for 5,000+ tx/s with either signature set (not measured here). The rest is bandwidth and disk:

| At 5,000 tx/s, per validator | ML-DSA-65 wallets | ML-DSA-44 wallets |
|---|---|---|
| Transactions in (and about as much out to peers) | about 17 MB/s | about 13 MB/s |
| Blocks that still have signatures (1,000 to 2,000 of them) | up to about 140 GB | up to about 100 GB |
| Blocks after signatures are removed | about 35 GB a day | about 35 GB a day |

Those are full-load figures. A quieter network uses proportionally less.

### Private payments

Private payments are experimental and off unless the network switches them on (PRIVACY-DESIGN.md). Where they are on, every block has room for them apart from its 25,000 ordinary payments: 32 payments that can spend two notes by default, 8 a second; with the second form of proof (1.1.0, rule `faster-proofs`, below) the same room holds 53 of them, 13 a second. The room is counted by the work of checking a proof, so other sizes take more or less of it: a payment that can spend 4 or 8 notes takes 1.75 or 3.25 times as much; from 0.6.2, a payment that one note covers takes five eighths (51 a block, 12 a second) and coins moved in from a public balance a quarter (128 a block, 32 a second). The number is the genesis parameter `maxShieldedPerBlock` (4 to 256).

Measured with `tools/loadtest-private.js` on a 2-core machine (Intel Xeon 2.3 GHz), validators in their own processes, payments made ahead of time and released at once:

| | |
|---|---|
| One validator, default room | **8.0 private payments a second**: 32 in every block, blocks on time |
| The same with 25,000 ordinary payments in every block (batch payments) | 7.2 a second, and 5,900 ordinary payments a second; blocks 4.2 s |
| Room for 64 a block, one proof thread | 10.9 a second |
| Room for 96 a block, two proof threads | 19.7 a second |
| Four validators sharing the two cores | 4.3 a second (each proof is checked four times on this one machine); blocks 4.0 s on average |
| Payments that one note covers (0.6.2), default room | **12.7 a second**: 51 in every block, blocks on time |
| Coins moved in (0.6.2), each from its own account, default room | **21.5 a second** here: 128 in the first block, then as many as this machine's one proof thread checks (about 38 a second); the room allows 32 a second |
| CPU per private payment per validator | 0.09 s (0.2 s and 0.3 s for the two larger sizes; 0.056 s for one note, 0.026 s for coins moved in) |
| Bytes per private payment | 150 KB (251 KB and 455 KB; 99 KB for one note, 48 KB for coins moved in); about 4 KB once its block is old and the proof is removed |
| One wallet moving coins in, one payment after another | 9 a second (0.08 s to make a proof; 2.3 a second before 0.6.2) |

Reproduce with `node tools/loadtest-private.js` (add `--per-block 64`, `--zk-threads 2`, `--public 150`, `--places 0`, `1`, `4` or `8`, or `--validators 4`).

What a validator needs: proofs are checked on worker threads, half the cores by default (`--zk-threads`, 1 to 8), and one thread checks about 11 two-note payments a second (18 one-note ones, 38 of coins moved in: the same work either way, since the room is counted by it). The default room keeps one thread two thirds busy when every block is full; with 4 cores (two threads) a full block's proofs take 1.3 of the block's 4 seconds, and a node that is catching up checks proofs three times as fast as the chain can add them. To give a new network another number, allow about half of what its validators' proof threads can check in a block: threads x 11 x 4 x 0.5. A full block of private payments is 4.8 MB, and 8.0 MB with second-form proofs (53 of them). If every block were full of first-form ones, a node would hold about 10 GB of recent blocks and grow by 3 GB a day behind them (about 17 GB and 5 GB with the second form), because proofs are removed from old blocks along with signatures (see "Signatures and proofs removed from old blocks"); an archive node keeps everything, 103 GB a day at that load. `--metrics-port` shows the private payments and proofs that are waiting and the proofs checked.

What makes it fast (details in [README.md](README.md#performance-design)):
- **Native post-quantum crypto on Node.js 24.** Signatures are checked on OpenSSL's own thread pool, with no copies between threads, a backlog that keeps every thread busy, answers in submission order, and refusal of new work when overloaded. **Run servers on Node.js 24.** `--verify-threads` sets how many checks run at once (default: cores minus one, at least two).
- **Wallets send binary.** A transaction arrives as about 3.4 KB instead of 4.8 KB of JSON. The received bytes become its stored encoding, and its signature is checked straight from them.
- **ML-DSA-44, if a wallet wants it.** 2,420-byte signatures instead of 3,309, and about a third less work to check them.
- **Each block is executed once per node.** The proposer builds, executes and signs in one pass; validators reuse their check when the block commits.
- **Copy-on-write state.** Running a block forks the state in O(1) and commits in O(changes). At a million accounts the old copy took 1.24 s per block.
- **Cheaper hashing and caches.** One-shot SHA3, binary Merkle hashing, transaction IDs written straight in canonical order, and caches tied to each transaction's exact content.
- **Network.** Announce-then-fetch relay with binary batches, gossip serialized once, linear frame assembly, and compact block proposals. Light wallets get headers only.
- **Storage.** Binary block records with the header first, a size-limited cache, and durability handled in the background. Catch-up sync sends blocks in binary parts, checks each commit first and checks signatures off the main thread.
- **Block building.** One queue per sender in a heap ordered by fee, so building a block is linear in the mempool whatever the fees look like.
- **Nothing else on the hot path.** The public API reuses each answer for a second within a block; snapshots are written in the background.

### Network rules that changed

Version 1.0.0 has four rule changes, for every network, and one setting that a new network's genesis fixes for good (the size of the state tree, after the four):

- **`unstake-wait`: unstaked coins wait 21 days, and the penalty for signing twice reaches them.** Until now coins taken out of a stake were back in the balance after 30 blocks (two minutes), and the 5% penalty for signing two blocks was taken from whatever the validator still had staked when the proof reached a block. A validator could sign twice, unstake in the same block, and lose nothing. With `unstake-wait` on:
  - Coins taken out of a stake are released after `unbondingBlocks` blocks. The default is 453,600, which is 21 days at one block every 4 seconds; `make-genesis.js` writes it into the genesis, and a network with another block time sets the number that makes 21 days.
  - The penalty takes 5% of the stake and 5% of every amount that left the stake at the height of the two votes or later. Coins that left before the votes did not stand behind them and are not touched. No coin pays twice, however many proofs of one incident there are.
  - Proof is accepted until the block before those coins would be released (one block less than the wait; it was 10,000 blocks). Proof that would find nothing to act on is refused, so a block takes no more than one per incident.
  - One address can have 8 unstakes waiting at a time. Several in one block count as one.
  - What an address has waiting is a leaf of its own in the state tree, and so is the record of each penalty. Before, each was one list for the whole network that every node read and hashed again for every block, and that anybody could make longer for a fee of 0.001 UMB an entry.
  - New networks made with `make-genesis.js` have it from block 0, and `verify-genesis.js --mainnet` refuses a genesis without it. A running network switches by the usual signalling (below). Coins that were already waiting when it switches on keep their 30 blocks.
  - The test network the app makes for itself has it too, so unstaking there also takes 21 days of running time. The app starts that test network afresh the first time 1.0.0 runs, as with every version that changes a rule; your wallet stays.
- **`key-leaves`: an account's public key is a leaf of its own in the state tree.** An account's leaf carried its whole public key, 4 KB of text. Every payment changes two balances, so a full block read and hashed 50,000 of those leaves again: most of the work of its state root. And a light wallet was sent the key with every proof of a balance, every six seconds. With `key-leaves` on, the account's leaf says only that the key is known, and the key is a leaf of its own, written once. An address is the hash of its key, so nothing is lost.
  - The state root of a full block takes less than half the time (measurements below), and a light wallet's proof of a balance is 1.3 KB instead of 5.2 KB.
  - The block that switches it on makes the tree anew, once: about 15 seconds per million accounts on a small server. Every block after it is quicker.
  - New networks have it from block 0; a running one switches by signalling. Light wallets need no update for it.

- **`pay-leaves`: the webhost pay ledger in leaves of its own, and one receipt per customer.** The ledger of a pay period (which customers count, for which webhosts) was one leaf of the state tree, and it also kept the number of every receipt claimed in the period. Every node read and hashed all of it again for every block, because the pool in it grows with every block: 19 ms a block with 10,000 customers, 220 ms with 100,000. And a customer signs a receipt for every tunnel, one every 45 seconds while it is connected, and a webhost's node claimed every one: with 10,000 customers connected for an hour that is 800,000 receipt numbers in the leaf and **1.2 seconds of every node's time per block** (2.3 seconds in a block with a claim). A webhost that wanted to could do worse on purpose: one customer wallet of its own, a fresh receipt number each time, 7,500 receipts a block for a fee of 0.4 UMB. With `pay-leaves` on:
  - A customer counts once for a webhost in a period. A receipt that would count it again is refused, whatever its number, so every receipt in a block is a customer more for some webhost, and no receipt numbers are kept.
  - Each customer's entry is a leaf of its own, the customers of a period stand in a queue in the order they came (64 to a leaf), and the head counts of the period and of each webhost are small leaves. A block costs what changed in it: 0.8 ms where it was 19 to 1,200. A light wallet of a webhost is shown its two head counts by proof (it used to fetch the whole ledger once a minute).
  - The pay-out reads the period's customers once, as before (12 ms per 10,000), and gives every webhost what the older rule gives it, to the last millionth: the tests run both rules side by side over three periods. What the period held is then cleared 512 customers a block.
  - One customer can count for 64 webhosts in a period; a claim for a 65th is refused. (Without a limit, a wallet that opens a tunnel to every webhost on the network makes each of their claims rewrite a longer and longer list.)
  - A receipt may leave out the customer's public key when the chain already has it (it has, for every customer that ever sent a payment): 4 KB of the receipt's 10. A webhost's node leaves it out by itself.
  - A webhost's node keeps one receipt per customer and period and lets the others go as they arrive, on every network, with or without the rule.
  - New networks have it from block 0, and `verify-genesis.js` warns about a genesis without it. A running network switches by signalling; the block that does it takes the older ledger over as it stands.
- **`fee-by-size`: a transaction pays for the room it takes.** The least fee was 0.001 UMB whatever a transaction's size, and a block has room for 80 MB. A claim of 20 receipts takes 140 to 220 KB of that room, 40 to 60 times what a payment takes, for the same fee. With `fee-by-size` on, a transaction pays 0.001 UMB for every 8 KB (8,192 bytes) of a block's room it takes, counted as the block counts it:
  - Every ordinary transaction is smaller than that and pays as before. The largest measured: a webhost's registration with its key, 7.9 KB; the first payment from an address, with its key and the longest note, 7.4 KB.
  - A claim of 20 receipts pays 0.018 UMB (0.027 with the customers' keys in it). It still pays out far more than that.
  - Filling a block's room now costs at least 10 UMB of fees, as filling it with payments always did (25 UMB).
  - Private payments keep the fee they have (0.1 UMB for a payment that spends two notes), which already pays for checking their proof, and their own room in a block.
  - Wallets work the fee out by themselves (`signTxWithFee` in core/chain.js) and pay it by size whether the rule is on yet or not, so a transaction made in the block where it switches on is good on both sides of it.
  - New networks have it from block 0; a running one switches by signalling.

Until one of the four activates on a network, nothing changes there: the same blocks are valid and the state roots are the same, so 0.6.2 and 1.0.0 nodes follow one another until then. A node that is updated keeps its data folder: 1.0.0 reads the snapshots, the blocks and the unclaimed receipts 0.6.2 left, and writes its own snapshots from then on. (`tools/upgrade-from-062.js` does exactly that with the code of both releases: a 0.6.2 node runs a small network and stops, 1.0.0 takes the folder over, claims the receipts, switches the four rules on by signalling, and then applies every block again from the genesis.) Going back to 0.6.2 works for as long as none of the four rules has switched on (the same tool tries it): 0.6.2 does not read the newer snapshots, so it applies the blocks again from the last snapshot of its own, or from the genesis on a node that keeps every block. Validators can update one at a time: the same tool runs a network of a 0.6.2 validator and a 1.0.0 validator, which make blocks together (each block needs both) and pass payments between them, while the rules stay off because only half the stake asks for them. And a new node of 0.6.2 can still start from a checkpoint that a node of 1.0.0 serves (as one text, the form 0.6.2 asks for), for as long as none of the four rules is in force and the text is not over 256 MB (about 60,000 accounts that have sent a payment): after that it could not follow the chain anyway.

**The size of the state tree: `stateTreeBits`.** The tree splits the state into buckets, 65,536 of them unless the genesis says otherwise. A key that is new moves its neighbours in its bucket, so the bucket's tree is made anew, and proof that an address has no account means sending its whole bucket. Both grow with the accounts per bucket: 30 leaves at a million accounts, 300 at ten million, where a block of 25,000 payments to new addresses takes seconds to check (and anybody can send one), and a proof of absence carries a hundred and fifty public keys. `make-genesis.js` now writes `"stateTreeBits": 20`, a million buckets, which puts that point sixteen times further out. The price is 64 MB of memory for the fixed tree above the buckets once the network has a few hundred thousand accounts, and about a tenth more work per full block while it has fewer than that. Measured with a million accounts: a full block's root 670 ms with 65,536 buckets and 642 ms with a million; 25,000 payments to new accounts 919 ms and 706 ms; proof that an address is unused 21 leaves (four of them 4 KB public keys) and 2 leaves. The number is part of how every state root is worked out: a network keeps the one in its genesis, and a genesis that names none has 65,536. `verify-genesis.js` says which it is. Light wallets take the number from the genesis and never from a proof (a path one step longer than the tree is tall, begun at one of the two leaves of a bucket, hashes up to the same root).

### The same work with less effort (1.0.0)

A reading of all the code for work done more often than it needs doing, in three rounds: first what a node does again for every block, then what grows with the number of accounts, then what was still left over. None of this changes a rule; the four rule changes above came out of the same reading.

| Where | Before | Now |
|---|---|---|
| State root after a full block (25,000 payments, 100,000 accounts, a 2-core machine) | 813 ms | 760 ms, and 366 ms with `key-leaves` on |
| The same with a million accounts | 1,609 ms | 1,014 ms, and 723 ms with `key-leaves` on |
| A bucket of the state tree when one leaf in it changes | every leaf of the bucket hashed again, and the bucket copied | the hashes above that leaf (the bucket keeps its levels) |
| 64 proofs for a light wallet, a million accounts | 1.5 ms (each bucket's tree built for each proof) | 0.3 ms (read off) |
| The rules for one transfer (signature already checked) | 2.5 µs | 1.3 µs: a balance change walks the state's layers once instead of three times, and a changed account is noted by its address (the text "a:" + address used to be made for every write, three times per payment: the largest single cost of applying one) |
| A commit of 100 validators, read again (a block's checks read it 5 to 6 times) | 3.6 ms each time | 0.03 ms: a vote that checked out is remembered by its signature and what it signed |
| The validator list | made again from every stake whenever any account's key was added (every block on a busy network): 68 ms a block with 200,000 small stakers, which cost anybody 200 UMB to create | kept from an index of validator-sized stakes, 0.02 ms; a block that changes none of them makes nothing again |
| **A snapshot of the state** (every 200 blocks, for restarts and for new nodes) | one text of everything: 387 MB and 1.6 seconds of the node standing still per 100,000 accounts that ever sent a payment, nearly all of it their public keys, written out again every time. **Past about 138,000 such accounts (200,000 with ML-DSA-44 wallets) no snapshot at all**: a text cannot be longer than 512 MB. Reading one back, and sending one to a new node, failed at the same size. An account with a key costs whoever wants one 0.002 UMB | two files: the public keys in a log that each is added to once (as bytes), and the rest of the state in lines of a few KB. 12 MB and 0.16 seconds per 100,000 accounts; tested with 400,000. A new node fetches both files a part at a time, into files, and checks them before using them. Snapshots are taken less often when one takes more than a hundredth of the time between them |
| **Memory per account** | 4.0 KB for its public key as hex text (2.7 KB for ML-DSA-44), 0.9 KB for its two leaves in the state tree, all of it in Node's heap, which Node limits: a million accounts were 5 GB | the key stays on disk, in the log a snapshot already writes it to (added as its block is written), and the node holds where it lies: one number. The tree keeps its hashes as bytes: 0.3 KB. **0.9 KB an account in all instead of 5 KB**; a million accounts 0.9 GB. The keys read most lately are kept in memory (at most 128 MB, enough for every sender of two full blocks): a key read from disk takes 3 µs, from memory 0.2 µs, and throughput is unchanged |
| The state tree in memory | every hash a 64-character text of its own, every level of the tree above the buckets copied for each new tree (a megabyte of references per block): 86 MB per 100,000 accounts | hashes as bytes, 32 each, in blocks of four levels; a new tree copies the pages it writes to: 35 MB per 100,000 accounts (292 MB instead of 545 MB at a million), and the root after a small block (10 payments) in 0.6 ms instead of 1.7 ms. A full block's root takes about a tenth less |
| A leaf that is not there, removed | its whole bucket made anew (the state asks for this five times a block, for the leaves that exist once for the whole network and mostly don't) | nothing |
| **The webhost pay ledger** (rule `pay-leaves`, above) | read and hashed whole for every block: 19 ms a block with 10,000 customers, 220 ms with 100,000, 1.2 seconds with 10,000 customers connected for an hour | 0.8 ms a block, whatever the number of customers |
| A webhost's receipts | every receipt kept, written to disk and claimed: one per customer every 45 seconds | one per customer and period |
| A webhost's claim that is refused (a customer's coins left between sending and the block) | all its receipts (up to 20) were already let go when it was sent: lost | receipts are held until the chain counts the customer; a refused claim is tried again in halves, so the one bad receipt is found and the rest are claimed |
| A claim's receipts on the wire and on disk (with `pay-leaves` on) | 10.6 KB each: key and signature as hex text in JSON | 5.3 KB as bytes, 3.4 KB when the chain has the customer's key (a block counts a claim against its room as before, so nodes agree whichever form they hold) |
| A webhost's receipts on disk | the whole file written for every receipt: 5.4 GB of writes, and 9 seconds of the node standing still, for 1,000 receipts | one line appended per receipt: 10.7 MB and 20 ms for the same 1,000 |
| A webhost's held receipts | every signature looked up again for every block (63 ms a block with 1,000 held) | checked once |
| The webhost pay-out at the end of a period | customers counted once per webhost (webhosts × customers) | one pass over the customers |
| A proposal re-sent by its proposer | whatever was there when a timer fired, a proposal made a moment before included; every node passed it on (with full blocks: 1.6 MB round the network again) | only what has been out for a whole interval: a height decided in time re-sends nothing |
| Vote totals in consensus | counted from the votes after every message (validators squared per height) | kept as running totals |
| A block being put together from its list of transactions while some are still arriving | the whole list looked through again for every batch that arrived | only what is missing |
| The public API's answers | kept until 2,000 had gathered (a few hundred KB each) | dropped with every block |
| The faucet's log | read and parsed for every request, a repeated one included | read once |
| A light wallet's headers on disk | written after every block: a quarter of a megabyte every four seconds, about 6 GB a day | at most every half minute, and when the wallet stops |
| What a light wallet asks nodes for | every validator's webhost record every six seconds (a gigabyte a day on a network of a hundred), the pay ledger of the whole network once a minute | records it has no answer for yet, then four per request in turn; the pay ledger only if it is a webhost |
| The app's window | two overview requests when a block and the timer coincided; the background picture drawn 60 times a second; mesh updates sent to a hidden window | one request at a time; 30 frames a second; nothing sent to a window nobody can see |
| The website | the traffic figures fetched twice per poll (map and meter), also from hidden tabs; the orbit drawn while scrolled out of view | fetched once, only while the page is visible; drawn only while on screen |

What a node still needs more of as the network grows, and what would change it:

- **The state other than the keys is held in memory**: about 0.9 KB per account that has ever sent a payment, 0.4 KB per account that has only received. A million sending accounts is 0.9 GB, ten million 9 GB. (The public keys, 2 KB each, stay on disk since 1.0.0.)
- **Node's heap limit.** Nearly all of that is in Node's heap, whose own limit is usually 2 to 4 GB: beyond three to five million accounts a node must be started with a higher one (`node --max-old-space-size=8192 scripts/node.js ...`).
- **A tree of 16 million buckets (`stateTreeBits` 24)** copies two megabytes of references for every block's tree, about a millisecond. A million buckets (20) is what `make-genesis.js` writes.
- **The pay-out reads every customer of the period in one block** (12 ms per 10,000 customers, once an hour). It has to be one block: a customer counts only if it holds the minimum at that moment, so that the same coins cannot count in two wallets.
- **A network without `fee-by-size` and `pay-leaves`** lets a large transaction pay what a payment pays, and lets a webhost fill blocks with receipts for 0.4 UMB each. Switch both on (new networks have them).

Version 0.6.2 has two rule changes for every network and one for private payments:

- **`proposer-rotation`: validators take turns proposing, in proportion to stake.** Until now the proposer of a block was drawn using the previous block's hash, and the proposer of that block chooses its timestamp and so its hash. By trying timestamps (about ten for a validator with 10% of the stake) it could draw itself again, block after block: in a test, a validator with 2% of the stake proposed 370 blocks in a row from its first turn on. It would have kept every proposer reward and fee, decided alone which transactions got in, and cast every vote on network upgrades, which are counted per block. Blocks stayed valid and final throughout, so no coins could be taken this way. With `proposer-rotation` on, the order of proposers follows from the validator set alone (the rotation Tendermint uses: every validator's priority grows by its stake each turn, the highest proposes and pays the total), and nothing in a block changes it. A validator with 10% of the stake proposes exactly one block in ten. What it costs: the order is known in advance; if the validator whose turn it is can't be reached, the round times out and the next in line proposes.
  - New networks made with `make-genesis.js` have it from block 0. **Make any network that matters with it on from the start.**
  - A running network switches by the usual signalling (below). A validator that is already exploiting the old rule proposes every block, so it can also keep the switch from locking in; if that ever happens on a network, the remedy is a new genesis.
- **`strict-blocks`: nothing extra in blocks and transactions.** A transaction's ID covers its own fields, and the rules read only those. A field of someone's invention (anything under the name `hash`, as it happened) was covered by nothing: whoever passed a payment on could hang megabytes on it, and it stayed the same payment with a valid signature, was counted at its new size against the block's room, and was stored by every node. A proposer could likewise add unread data to its block's header or pad the previous block's signatures with entries that aren't signatures. With `strict-blocks` on, a block may hold no such transaction, its header is limited to 16 KB, and its record of the previous block's signatures lists valid ones only, one per validator. New networks have it from block 0; running networks switch by signalling.
  - Nodes on 0.6.2 already refuse such transactions from peers and wallets, and keep and pass on blocks in their plain form, whatever the network's rules: that part needs no vote.
- **Private payments (`shielded`, experimental): a payment's ID covers its proof by the proof's hash**, which lets nodes remove old proofs (below) and send them as bytes instead of base64. **And a payment may spend one note, or none.** Coins moved in from a public balance used to carry the proof of a two-note payment with both places empty; they now carry a proof of their own, less than a third as long (48 KB on the wire instead of 150), for a quarter of the fee (0.025 UMB) and of the block's room. A payment that one of the wallet's notes covers spends that one note: 99 KB, 0.0625 UMB. Wallets choose by themselves. What a payment of the one-note size shows that a two-note one doesn't: that it spent at most one note (PRIVACY-DESIGN.md, section 2.3). The feature signals on a new bit again, so validators on 0.6.1 and on 0.6.2 can never switch it on together under different rules. Update every validator to 0.6.2 before any of them signals for `shielded`. A test network that had private payments on under 0.6.0 or 0.6.1 needs a new genesis.

Until one of the two activates on a network, nothing changes there: the same blocks are valid and the state roots are the same, so 0.6.0, 0.6.1 and 0.6.2 nodes follow one another until then.

Version 0.6.1 changes only private payments, which no network should have switched on yet (they are experimental). A block now has separate room for them (above), where 0.6.0 had them share the room of ordinary payments, six to a block; and the feature signals on a new bit, so validators on 0.6.0 and on 0.6.1 can never switch it on together under different rules. Update every validator to 0.6.1 before any of them signals for `shielded`. A test network that had private payments on under 0.6.0 needs a new genesis. For a network that doesn't use them nothing changes: the same blocks are valid and the state roots are the same.

Version 0.6.0 (`package.json` then): **no flag day**. Its three rule changes switch on through network upgrades (below), so validators update at their own pace:

- **`pay-holders`.** A webhost's customer counts for the pay pool only if the wallet still holds the minimum when the pool is paid out. Before, one balance could be moved through many wallets during the period and counted for each.
- **`shared-accounts`.** New transaction types `shared_create`, `shared_propose`, `shared_approve` and `shared_cancel` (see "Shared accounts").
- **`memos`.** A payment may carry an encrypted note of up to 2 KB as `{memo: base64}` (other payment data stays limited to 1 KB).

New networks made with `make-genesis.js` have all three on from block 0 (`params.features`).

Version 0.5.0 (upgrade every validator together):

- **ML-DSA-44 wallets.** Transactions may be signed with ML-DSA-44 (1,312-byte keys, 2,420-byte signatures, NIST category 2). The key's length says which set it is. Validators on 0.4.0 reject these transactions.
- **Bigger default blocks:** `params.maxTxsPerBlock` 25,000 (was 20,000) and `params.maxBlockTxBytes` 80 MB (was 32 MB). They apply to every network whose genesis doesn't set them. Validators on 0.4.0 reject blocks above the old limits. `make-genesis.js` now writes the limits into every new genesis, so a later version's defaults can't change a running network.
- **Downtime counts only valid signatures.** A validator listed in a block's previous commit with a signature that doesn't verify now counts as having missed that block. Before, a proposer could list an offline validator with a made-up signature and spare it from jailing. Honest proposers only list signatures that verify, so existing chains replay unchanged.

Version 0.4.0:

- **Block capacity** is set in genesis: `params.maxBlockTxBytes` (1 to 128 MB), `params.maxTxsPerBlock` (100 to 50,000 payments) and, for private payments, `params.maxShieldedPerBlock` (4 to 256, default 32; see "Throughput").
- **Batch payments** (`multi_transfer`): one transaction and one signature pay 2 to 500 recipients, with a fee of at least 0.001 UMB per 4 recipients. Each recipient counts towards `maxTxsPerBlock`.
- **Old blocks without transaction signatures** are accepted when their commit verifies (see below).

### Three circuits on every system (1.18.0, helper version 8)

- **macOS:** circuit c takes turns on two utuns of its own (wg-quick, `umbra<2c>.conf`/`umbra<2c+1>.conf`, Table=off). Its share's routes lead into the one in use; the one before keeps its open connections by routes scoped to it (`route -ifscope`), as the first circuit's do. A next tunnel with the same address takes the peer in place (macOS keeps connections by address). Until a circuit has a tunnel its share is held by blackhole routes; the blackhole goes just before the route into the tunnel comes, and in between what starts goes by the first circuit's tunnel, never around the VPN. pf lets every circuit's utuns through.
- **Windows:** circuit c takes turns on WireGuard tunnels `umbra<2c>` and `umbra<2c+1>`, the one before behind metric 50 (strong host model), as the first circuit does. Until it has a tunnel its share leads into its first interface with no peer (address 169.254.251.c), where everything goes nowhere. WFP permits every circuit's interfaces that have a peer. `reroute`, `drop` and `clear-peer` take a circuit number.
- **Linux:** unchanged (marks, since 1.17.0); the helper reports version 8.
- The app asks for helper 8 on every system: "Update VPN helper" shows on the VPN page for an older one (which still works, with one circuit), and "Find the problem" suggests it.
- Tests: `vpntest` (the macOS helper's circuits), `pftest` (a real Mac: circuit 1's utuns, its share, pf, the hold), `winvpntest` (a real Windows: circuit 1's two tunnels, metric, reroute, hold).

### VPN page and padding (1.17.1)

- The green "Two hops" switch at the top is now a 1 · 2 · 3 hops control; the "three webhosts" setting lower down is gone.
- The path shows every hop with the country code its operator states: Entry, Middle and Exit for three hops (`··` where none is stated).
- A Circuits panel lists each circuit: up or waiting, its webhosts' countries in order, and how many hops. Where fewer run than the network asks for (Windows and macOS run one for now, or an old helper on Linux) it says so and why.
- Strong padding is on by default, in the app, in settings kept for "always on" (`strongPad`) and in the wallet (`vpn on --light-pad` for light only, `--no-pad` for none). A choice made before 1.17.1 was only the old default, so it is not carried over.

### Three circuits (1.17.0)

- **The VPN runs three tunnels at once** on the main network (`"vpnCircuits": 3` in the customer
  edition's network.json; other networks keep one). The internet's addresses are split between
  them by /8, with a key drawn anew each time the VPN turns on: a destination always goes through
  the same circuit, and no exit sees more than about a third of where this computer goes. Each
  circuit has its own webhosts (two or three hops as set): no exit or middle is another circuit's
  entry, exit or middle, and with one hop no two circuits share a webhost. Each changes webhost on
  its own, without cuts.
- **A circuit without a tunnel holds its share back**: its addresses lead nowhere (blackhole
  routes) until it has one, with or without the kill switch; the other circuits go on. The VPN page
  says how many are up.
- **Sessions that stand in for the VPN** run as many while it is off.
- Three circuits need the Linux helper of this release with nftables. On Windows and macOS, and
  with an older helper, the VPN runs one circuit as before.

### Two tunnels taking turns, three hops, light padding, an exit per website (1.16.0)

- **The VPN changes webhost without cutting anything.** The next tunnel comes up beside the one in
  use and shakes hands first; then new connections go into it, and those that were open finish in
  the tunnel they began in. That one is closed once only keepalives have gone through it for 20
  seconds, plus a random wait of up to 40 seconds drawn for each tunnel, or when its webhost's time
  for it is nearly up (a tunnel now asks webhosts for up to ten minutes, which every release
  allows; new connections still move every 2 to 6 minutes). The firewall lets both through the
  whole time. The decoy tunnel and the sessions that stand in for the VPN linger the same way. It
  needs the VPN helper of this release (version 7): install it again from the VPN page, or
  `deploy/vpn/install-helper-*.sh`. An older helper changes webhost as before. On Linux the two
  tunnels are `umbra0` and `umbra1`, and each connection carries a mark of the tunnel it began in
  (conntrack) by which it is routed, so two webhosts that give this computer the same address are
  no trouble; on macOS a second utun with routes scoped to the old one; on Windows a second
  WireGuard tunnel and interface metrics (on those two a change to a tunnel with the same address
  is made as before).
- **Three hops** (VPN settings, `vpn on --three-hop`): entry, middle, exit. No webhost knows both
  who you are and where your traffic leaves; WireGuard still runs to the exit. The entry and the
  middle need 1.16.0; the exit does not. A two-hop request now looks the same to the entry.
- **Light padding by default**, a quarter of the strong setting, also for the decoy and stand-in
  sessions. "Strong padding" on the VPN page, on by default since 1.17.1 (`--light-pad` for light only), none with `--no-pad`.
- **An exit per website** in Browser profiles on their own route: up to six exits, one site always
  through the same one while the profile is open. A profile that keeps one address still uses one.
- **Firefox profiles** turn off location, pings, beacons, battery and gamepads; strict ones also
  hide cameras and microphones and turn off WebGL. With a country chosen for the VPN, a profile
  shows that country's time zone (Linux and macOS).
- **Webhosts keep less**: a node no longer writes a wallet's internet address in its log, only the
  addresses of nodes that anyone can dial anyway. What a webhost holds of a customer is in memory
  only and for the tunnel's life (session, link, WireGuard key, bytes), plus the receipts it is paid
  by, which name the customer's pay account and not its address.
- **The separate pay account** changes every 5 to 8 days instead of 30 to 40.
- **A tunnel's hops in different countries** where there are enough webhosts: the exit not in the
  entry's country, the middle of three in a third (unless a country is chosen for the exit).
- **`--api-unlimited`** (nodes with `--api-port`): no limit of 240 requests a minute per visitor, for
  an API that only your own tools or website reach.

### Security hardening (1.15.4)

- The wallet answers only the app's own window; every app window refuses permissions (camera,
  microphone, location, notifications), web views and new windows.
- The public API counts an IPv6 visitor by its /64, so a range of addresses can't get round its limit.
- The native proof checker: one bounds check rewritten so no sum can wrap, and no leak when memory
  runs out.

### Interface fixes (1.15.3)

- A payment can't be sent twice by a double press; opening Umbra again brings the running one to
  the front instead of a second copy on the same wallet; closing the window ends Umbra on macOS too.
- A proposal being typed in a shared account is no longer wiped every 5 seconds; on the Browser
  page, the confirmation for switching off "Keep sign-ins" no longer stands in for Delete's.
- Light wallets know the rules their genesis switches on before they sync (the unstake wait showed
  30 blocks instead of 21 days).
- VPN page: the right words while connecting and while turning off. Ledger: no "undefined",
  readable ages. Overview: the activity list fills its column and scrolls in a short window.
- The full test goes through every page with the VPN off, on, turning off and off again.

### Exchanges: payments out of the private pool are deposits (1.15.2)

The wallet RPC lists a private payment that pays coins out to one of its addresses as a deposit
(`"from": null`) and sweeps it (WALLET-RPC.md). Exchange nodes should run 1.15.2 before private
payments switch on. Nothing else changes.

### Private payments voted for by default, twice their room, a native proof checker (1.15.1)

- **A validator on 1.15.1 votes for private payments without being asked**: for the ceiling on the
  private pool, then the expiry, then private payments, then `private-room` (bit 18), each once the
  one before has locked in. Each needs 80% of a 1,000-block window and switches on 21,600 blocks
  after it locks in. A validator that should not vote for them starts with
  `--no-signal private-limit,private-expiry,shielded,private-room`. PRIVATE-VOTE.md has the plan and
  what can't be undone.
- **`private-room`**: once on, a block holds twice the private payments its genesis says (on umbra-5
  about 106 two-note payments of the second form instead of 53, some 26 a second). Before it is on,
  nothing changes, and a block with more is refused as before.
- **A native proof checker** (`src/zk/native/zkfast.c`, Linux on x86-64 with AES-NI and PCLMULQDQ):
  `npm install` builds it if the computer has a C compiler; without one, proofs are checked as
  before. It is used only after it gave the same answers as the reference at start-up, and
  `UMBRA_ZK_NATIVE=0` leaves it out. A two-note payment checks in about 18 ms instead of 44 on one
  core; one validator measured 45 private payments a second instead of 16
  (`tools/loadtest-private.js`). It decides nothing: it computes values that `proof.js` compares.
  `node scripts/zknativetest.js` compares it with the reference.
- **The wallet's Send takes private addresses** (uz1…): once private payments are on, such a payment
  goes from the private balance.

### Two hops by default, the same first webhosts, one owner's webhosts kept apart, a steady line (1.15.0)

**Two hops unless one is chosen.** The app's switch is on and `vpn on` goes through two webhosts; `--one-hop` or
the switch gives one, and the wallet remembers it. The second webhost is not paid for a customer (see "Two hops").

**The same first webhosts** (`src/network/entries.js`). With two hops, everything of a wallet's that has two
webhosts or looks like it begins at the same two, for 30 to 60 days each: the VPN, its decoy, the sessions that
stand in for it, browser profiles' own routes. Somebody who runs several webhosts could match what goes in at one
with what comes out at another; with a new first webhost every few minutes each wallet would meet such a pair
before long. The second webhost changes with every tunnel as before. One that is away is waited for 20
seconds, then a further one stands in, and it is first again when it is back; at most six are tried in a period.
With one hop none of this is used, as the same webhost would see everything for weeks.
What it does not change: every node a wallet is linked to knows that its address runs Umbra.

**One owner's webhosts are not used together** where that can be told: the same end of the name
(`a.example.org`, `b.example.org`), the same /16 network, or the same `--owner` word. If nothing else is
left they are used all the same, rather than none. **Webhost operators with several servers: start each with
`--owner <any word>`, the same on all of them.** Its hash is sent to other nodes, which shows that they belong
together; take a word nobody would guess. A dishonest operator can leave it out.

**A steady line** (`src/network/steady.js`; off by default; VPN settings, `vpn on --steady 1`). Both ends of the
link to the first webhost send cells of 1,500 bytes at moments only the clock decides: 1, 2 or 5 Mbit/s each
way, 11 GB a day each way for each. Whoever watches the line sees that the VPN is on, and not when or how
much it is used. The VPN is no faster than that. It needs a first webhost on 1.15.0. A webhost keeps up at
most 20 at a time; `"vpnSteady": false` in network.json turns it off.

### Browser profiles, own routes, a hidden wallet, always on, countries, less data (1.14.0)

**Firefox profiles** (`src/app/firefox.js`, `src/app/vpn-gate.js`; Browser page). Umbra opens the
Firefox installed on the computer, so its security updates stay Mozilla's. Each profile has its own
sign-ins, history and tabs. By default a profile keeps them and works through the VPN only: its one
way out is a small proxy in Umbra that passes connections on while the VPN is connected, and only to
addresses inside the tunnel. With the VPN off, or Umbra closed, pages don't load.

**A sandbox for each profile** (`src/app/sandbox.js`; on for every profile until it is switched off).
On Linux the whole Firefox runs in one made with bubblewrap: the user's folder is empty but for
the profile and its own download folder (`Downloads/Umbra/<name>`), no other program can be seen or
asked, there is no camera, and a profile that goes through Umbra has no network at all, only a
socket to its gate. Firefox's own sandbox works inside it as before. Without bubblewrap
(`sudo apt install bubblewrap`), or where the system lets no program make namespaces, such a profile
stays closed and says why. The limits: under X11 programs on one screen can watch each other (under
Wayland they can't, and X11 is then left out), and the kernel is shared. A snap of Firefox has the
snap's own sandbox. macOS allows no sandbox around a program that makes one itself, and Windows has
none that Firefox runs in, so there Firefox's own does the work and the app says so. On every system
pages can't start other programs, documents run no scripts, and add-ons that other programs
put there stay off; a strict profile also has no just-in-time compiler.

- A profile that doesn't keep sessions is deleted when its window closes, or when Umbra next starts.
- "Strict" turns on Firefox's resistFingerprinting and turns video calls off. Some sites break.
- Profiles aren't encrypted: whoever can read the user's files can read them. Two profiles open at
  once share an internet address.
- Tested with Firefox 153 ESR on Linux. A snap of Firefox (Ubuntu's default) keeps its profiles under
  `~/snap/firefox/common/umbra`, the only place it can see.

**Routes of their own** (`src/network/streams.js`, `src/app/own-route.js`). A browser profile can go through
two webhosts of its own, with the VPN on or off, and each route ends at another webhost while there are
enough. The second webhost opens the connections itself, so this needs no WireGuard, no VPN helper and no
administrator. The same is there for single programs: the VPN page starts a SOCKS5 proxy on
127.0.0.1:17891, and a program that is set to use it goes through two webhosts while the rest of the
computer goes as before.

- The first webhost sees this computer and nothing of what is inside. By the tunnel's length it can tell a
  route from a VPN tunnel. The second one sees the sites' names and addresses, not whose they are.
- A webhost does this where it runs 1.14.0 and offers the VPN; `"ownRoutes": false` in network.json turns it
  off. It never connects to private networks, to itself, or to port 25.
- What the VPN carries can't be chosen program by program: a program is either named the proxy or it isn't.

**Stay signed in** (VPN page; per profile with a route of its own, where it is on by default). Websites end a
session when they see another address every few minutes. With this on the tunnels change as before and end
at the same webhost while it can be reached, also after a restart. Off by default for the VPN: that
webhost sees more of what is opened, and websites can tell that the visits belong together. Cookies stay
in the browser; Umbra never reads or copies them.

**A hidden wallet** (`src/app/hidden-wallet.js`; Security page). For someone who could be made to open Umbra: the
wallet moves behind its passphrase, out of sight, and an empty one with another passphrase takes its
place. Every Umbra keeps an 8 MB file of random bytes, `spare.bin`; a hidden wallet is sealed in it and looks
the same. While it is open its files are in memory only.

- Umbra can't tell whether a wallet is hidden. Hiding another one replaces the first: back it up.
- Not hidden: a change of `spare.bin` between two copies of it, what recovery tools find from before,
  earlier backups, browser profiles, and payments between the two wallets.

**Always on** (`src/app/always-on.js`; VPN page). Umbra can open at sign-in, and hold everything back
from the moment it opens until the wallet is unlocked and the VPN is up. Not covered: the seconds
before Umbra opens, and the time after it is closed. It needs the VPN helper's firewall.

**The country websites see** (`src/vpn/exit-country.js`; VPN page). Webhosts say which country they are
in (`--region`), and nodes from 1.14.0 on pass that on to wallets. Once a tunnel is up the wallet asks
Cloudflare's trace page from inside it, and leaves a webhost that is somewhere else for a day. With no
webhost in the chosen country the VPN waits.

**Less data for an open wallet.** One node sends a wallet each block, not every node it is linked to;
with its window not in use none does, and it catches up in one step about once a minute. On a test
network of seven nodes with seven disguised links: 21.9 GB a day before, 9.3 while used, 6.2 while
resting, most of that the links' cover traffic. Nodes older than 1.14.0 go on sending every block.

### Seven more things for privacy (1.13.0)

**Private payments expire** (`private-expiry`, bit 17; a rule, voted in before private payments:
PRIVATE-VOTE.md). A payment names the last block it may be in, six to seven hours ahead, always a
multiple of 900 and the same for everyone who pays in that hour. Its notes are held until then,
and the wallet sends the very same payment again meanwhile when it left the usual way.

**The app answers this computer's DNS while the VPN is on** (`src/vpn/dns.js`). Until now the
webhost that carried the tunnel could read every name.

- Names are asked for through two webhosts, like balances: the first knows who asks, the second
  what. Never through one that carries this computer's traffic. Where there are no two that do
  it (they need 1.13.0, at different hosts), the app asks 1.1.1.1 over HTTPS through the tunnel.
- `"splitDns"` in network.json or the VPN page: `"prefer"`, `"require"`, `"off"`. `"dnsServer"`: another
  server that answers over HTTPS at its IPv4 address. `"vpnOwnDns": false`: as before 1.13.0.
- It needs helper version 5 on Linux (with nftables) and macOS: press "Update VPN helper". On
  Windows the app listens on port 53 of 127.0.0.1 itself. Where it can't be used, the VPN page says why.
- A webhost looks names up for others unless `"dnsForOthers": false`. It asks 1.1.1.1 over HTTPS, or
  its `"dnsServer"`; it keeps and logs no names.
- The webhost that answers could name a false address, as whoever carried the question always could.
  A site opened over HTTPS then fails to open instead of showing a copy.
- What it doesn't hide: the webhost with the traffic sees the addresses visited, and most sites
  still say their name when a connection opens. Containers and virtual machines on Linux ask
  through the tunnel as before.

**Sessions that stand in for the VPN** (`src/network/standin.js`; always on, no switch). Up to 1.12.0 a
wallet's tunnel without the VPN lasted 15 to 45 seconds and carried a few kilobytes, and one with it
lasted minutes and carried everything, so whoever watched the line could tell them apart. Now a
wallet whose VPN is off keeps a tunnel open the way the VPN does: 2 to 6 minutes, the next one
opened before it ends, through one webhost or two at random. In it moves what reading some 15
web pages an hour moves, in packets of WireGuard's sizes. Nothing is fetched from anywhere.

- Of two webhosts, the first is not told that a session is a stand-in. The one at the end knows.
- **There are always two sessions** (1.15.0), to different webhosts where there are enough: two stand-ins with
  the VPN off, the VPN and one stand-in, its decoy, with it on. From 1.14.4 to 1.14.6 there was one with the VPN off
  and two with it on, which told whoever watched that it was on.
- When the VPN goes on it takes the place of the first stand-in, at a webhost that the second one does not use,
  and when it goes off a stand-in follows. The second one goes on through both.
- Data, measured on a disguised link: about 1.4 GB a day for each session of a wallet that is open all day (so 2.8 GB
  with the VPN off, and 1.4 GB beside the VPN's own), on top of
  what a wallet used before. About half of it is the pages and half the tunnel being open all the time.
  For the webhosts together it is about 2 GB a day per session, since the first of two carries it in and out.
- It stops for a data limit: a wallet's for the day (VPN page, or `"dailyLimitGb"` in network.json;
  from 85% of it until midnight UTC), and a webhost's `--daily-limit` and `--rate-limit`. With them, and with webhosts older
  than 1.13.0, a wallet has the short tunnels it had before.
- Servers (`scripts/node.js`) and `--plain` nodes have none of their own.
- What it does not hide: a film or a large download stands out against reading, and while the VPN is
  on, the computer's direct connections to websites are missing from its line.

**Ad block in the VPN** (`src/vpn/trackers.js`; on by default, with one hop or two; switched off on
the VPN page, with `vpn on --allow-ads` or `"blockAds": false`). Known ad servers and trackers are not
looked up, in any program: a list of our own, checked on this computer. Ads that a site serves
itself (YouTube's, for one) still show, and nothing is blocked while the VPN is off. A longer one can be put in the wallet's folder as `dns-blocklist.txt` ("hosts" form or a name
to a line). A browser set to its own DNS over HTTPS passes it by; Firefox, unless its
user chose that, is told not to.

**Short-lived webhost keys** (`src/network/fresh-keys.js`). What a webhost opens for others (cells of
the private route, lookups, the inner half of a two-hop tunnel) is made for a key it changes every
twelve hours, signs with its registered key, and erases 75 minutes after. A key stolen later opens
nothing from before. They are kept in `fresh-keys.json` in the node's folder: never copy or back up
that file. A webhost with several copies of one wallet running would give out several keys at once,
which wallets take for an attempt to tell them apart: they go back to the registered key.

**Padding against traffic patterns** (`src/network/front.js`; off by default; VPN page, `vpn on --pad`).
Dummy packets around the start of each burst, after FRONT (USENIX Security 2020), between this
computer and the webhost it is linked to. In our test a page of 1.4 MB cost about half as much data
again on the way down. It makes guessing the site from the pattern harder, not impossible: later attacks
see through much of it. A webhost can refuse (`"vpnPadding": false`).

**Who signs for webhosts' pay** (`src/core/pay-account.js`; VPN page, `"vpnPay"`): this wallet, as before;
nobody; or a separate account that gets 100 UMB out of private notes, so that nothing on the chain
leads from the wallet to it. It is replaced every 30 to 40 days. It needs private payments, so it
does nothing on mainnet yet. The chain still shows that some account used those webhosts in those
hours. Zero-knowledge receipts would hide that as well, at about 100 KB of block per customer,
webhost and hour.

### Private payments made ready for a vote (1.12.0)

Nothing switches on by installing this release. PRIVATE-VOTE.md has the plan for mainnet.

- **A ceiling on the private pool** (`private-limit`, bit 16): with it on, private notes hold
  at most 1,000,000 UMB together. A payment that would add more is refused; payments between
  notes and coins going out never are. Only a further vote raises it.
- **The two switch on in order.** `--signal shielded` votes for the ceiling until it has
  locked in, and only then for private payments.
- **`--pause-private`, an operators' stop** (`"pausePrivate": true` in network.json): the
  validator leaves private payments out of its blocks and withholds its vote from a new block
  that has any. With a third of the stake doing so, none gets into a block. No rule changes,
  so nobody parts ways, and it ends when the flag is left out again. A validator that is
  already locked on a block, or sees one that 2/3 have voted for, votes as consensus requires.
- **`scripts/privatevotetest.js` rehearses the vote:** once at full length on mainnet's own
  numbers (26,600 blocks), and once on seven running validators, one of them on 1.11.0.
- Nodes on 1.11.0 and older follow the chain until the ceiling switches on, and stop there.

For wallets (the first two need private payments to be on; none changes a rule):

- **Coins in and out in standard amounts** (`src/core/shielded-parts.js`; Wallet > Private
  payments, or `shield 1234 --parts --over 24`): parts of 10 to 100,000 UMB at random times, in
  random order, one at a time. The list is kept in the wallet's sealed records and goes on when
  the wallet is opened again, at new random times.
- **A private address for each payer** (`private --new-address <label>`): two people can't tell
  that they pay the same wallet. They come back from the 24 words: a restored wallet tries the
  next five past the last one it found.
- **View keys** (`src/core/shielded-view.js`; Security > View key, or `view-key`): whoever has one
  sees a wallet's private payments and cannot spend. A spend can't be read from the chain
  without the spending key, so the wallet writes itself a line about each payment into the note
  that brings its change back; the reader takes that part on the wallet's word. A key for one
  private address shows only what came in on it. A key can't be taken back.
- **The app's screen locks** after 15 minutes without use (Security > Privacy on this computer;
  1 minute to an hour, or never), and with the computer's own screen. The node, the VPN and
  payments go on behind it, and the keys stay in memory: close the app to clear them.
- **A copied address is cleared** from the clipboard after two minutes. A clipboard manager that
  keeps a history has its own copy.
- **The window can be left out of screenshots** on Windows and macOS, and always is while the
  recovery phrase shows. Linux offers programs no way to do this.

### Balances asked for through webhosts, and the VPN on Windows (1.12.0)

**Private lookups** (`src/network/ask.js`). A light wallet asks a webhost it is linked to, which
passes the sealed question on to a second webhost, which answers it. The first sees where the
question comes from, the second what it is. This is the arrangement of Oblivious HTTP (RFC 9458)
with ML-KEM-768.

- On by default in light wallets. `"privateLookups"` in network.json, or Security > How your
  balance is asked for: `"prefer"` (a node is asked straight when no two webhosts answer),
  `"require"` (never straight), `"off"`.
- It needs two webhosts at different hosts on 1.12.0. A webhost needs no setting; one that runs
  `--plain` or has `"routeRelay": false` takes no part.
- A webhost passes questions to registered webhosts only, and so many a second for each peer.
- A question about the main address is about 30 KB with its answer, less than before (49 KB): it
  is packed. Passing it on costs webhosts the same again.
- What it doesn't hide: two webhosts of one owner can put the halves together, and a payment
  still shows its sender.

**The VPN moves on by itself** (`src/network/net-mesh.js`, `src/vpn/controller.js`).

- The next tunnel is opened 25 to 40 seconds before the one in use ends, through another webhost
  where there is one, and traffic moves over in one step. The old tunnel is let go once something
  has come back through the new one; if nothing does within 8 seconds, it is taken up again.
- A tunnel whose link breaks is given up at once, and one through which nothing comes back after
  15 seconds; the next is looked for right away.
- While it moves, a packet goes into a tunnel or nowhere. With the kill switch, traffic waits for
  as long as it takes. Without it, a minute at most, and then goes out directly: until 1.12.0 it
  did so at the end of every tunnel. The app now has the kill switch on unless it is turned off.
- What it can't do: a website sees another address after a move, so a download or a call that
  is under way can break and has to be started again.

**The VPN on Windows** (`deploy/vpn/windows`). The person installs WireGuard for Windows from
wireguard.com, then the app installs the helper.

**When the VPN on Windows doesn't work:** VPN page > VPN settings > "If the VPN doesn't work" (with the
VPN off). "Reinstall VPN helper" removes what the earlier helper left (its settings, its tunnel, a kill switch) and
installs it again; if Windows or an antivirus blocks it, the page says so, with Windows' own error
number. "Reinstall WireGuard" repairs WireGuard in place and never uninstalls it, so tunnels that you keep
in it stay. Where Windows has no copy to repair from, it gets the current one from wireguard.com and runs it only
with a valid signature of WireGuard LLC (`deploy/vpn/windows/reinstall-wireguard-windows.ps1`).

- The helper is one C# file. The installer compiles it with the compiler that is part of Windows,
  so no program without readable source runs as administrator. It is a Windows service, and takes
  orders over a pipe that only the installing user and administrators can open.
- Its firewall is the Windows Filtering Platform: with a tunnel up, or the kill switch on, only the
  tunnel, the local network (never DNS) and the Umbra nodes this app is linked to can be reached.
  Internet for virtual machines and WSL is refused meanwhile, not tunnelled.
- By hand, in an administrator PowerShell:
  `powershell -ExecutionPolicy Bypass -File deploy\vpn\windows\install-helper-windows.ps1 <SID>`
  (the SID that `whoami /user` shows); `uninstall-helper-windows.ps1` removes it.
- Checked by `scripts/winvpntest.js`, with real packets, on a Windows build machine.

### Where a payment comes from, two webhosts to a tunnel, macOS's firewall (1.11.0)

- **Public payments by the private route** (`src/core/public-route.js`; Wallet > Send, or
  `--route-public prefer|require`, or `"publicRoute"` in `network.json`; off by default). The
  payment goes into a chance tunnel and is passed on by webhosts, so the nodes a wallet is
  linked to do not see which internet address it came from. The ledger shows sender, recipient
  and amount as before. It takes half a minute or more instead of a block or two. The last
  webhost has to run 1.11.0. Validators, webhosts and the wallet RPC send the usual way.
- **Two hops** (`src/network/net-mesh.js`; VPN page, or `vpn on --two-hop`). WireGuard runs to
  a second webhost and the first passes its packets on. The first sees the customer and not the
  traffic, the second the traffic and not the customer. While it is on, no tunnel with one hop
  is opened: with no two webhosts at different places on 1.11.0 there is no tunnel.
  **The second webhost is not paid for that customer**: a receipt would name the customer's
  wallet. A webhost that wants no part in it sets `"twoHop": false` in its `network.json`.
  Someone who runs both webhosts, or watches both, can still match the packets by time and size.
- **Firewall and kill switch on macOS** (`scripts/vpn-helper.js`, pf). As on Linux: from the
  moment the kill switch is on, only the tunnel, the local network and linked Umbra nodes (by
  address and port) are reached. DNS outside the tunnel is refused, not redirected.
- **A WireGuard key for each tunnel**, so that webhosts cannot tell a returning customer by it.

**One fault put right, in every release with the kill switch: from the second tunnel on, nothing
came through.** Each webhost gives a customer another address inside its tunnel. With the kill
switch the interface stays up between tunnels, and it kept the first one's. The VPN helper has
to be updated for this ("Update VPN helper" on the VPN page, or run the install script again);
without the update the app makes the interface anew where the helper's firewall holds, and says
what to do where there is none.

### What other nodes learn of a wallet (1.10.0)

- **A wallet's address is no longer shown when a link opens.** Until 1.9.0 every node and
  wallet proved its address in a link's first message, which is not encrypted: every peer, and
  anyone on the way, could read which wallet was at which internet address. Now only
  validators and webhosts show theirs; it is public already. A node that becomes one tells
  its peers over the links it has (and opens those to older releases again, one at a time).
- **The app's node ID is new each time it starts**, as the command line's was.
- **Receipts are signed once per webhost and pay period**, and not at all by a wallet that
  holds too little to count as a customer. A receipt does show the wallet to that webhost,
  and to everyone once it is claimed on the chain: that is how webhosts are paid.
- **A light wallet's lookups are spread and mixed** (`src/light/lookups.js`). Each of its
  addresses is asked about at one node, among at least three that are not its own. Until 1.9.0
  every node was asked about all of them together. The decoys are kept in `lookups.json` in the wallet's
  folder, which does not name the wallet's addresses.
- **Links change their keys every ten minutes or so** (`rekey1`), with a new ML-KEM exchange
  mixed into the old secret. Keys copied out of a running machine open nothing sent before the
  last change, and nothing after the next unless the thief also sits on the link then.
- **Decoy visits look like one person's browsing** (`src/network/browsing.js`): 140 sites
  besides the chain's list, 40 of them for each wallet, a few often and most seldom, a third
  changed weekly, and sittings of a few pages.

What these do not do. Nodes run by one person can put together what each was asked. A node
still sees the wallet's internet address. One address in a few is the right one, not one in
thousands. A public payment still shows its sender, and the nodes a wallet is linked to are
the first to see it. Nothing on the chain changes, and older releases are spoken to as before.

One fault put right: a node with `--rate-limit` on a machine that is busy for moments could go
on taking tunnels when it had no room left (1.8.0 and 1.9.0). Blocks and votes were not affected.

### Nodes send each other a third of what they did: signatures as bytes, proposals as copies (1.9.0)

**What was left after 1.8.0.** With 30 validators a node sent 671 KB for a block, 14.8 GB a day, and nearly all of it was signatures written out as text. A validator's signature is 3,309 bytes, and in a vote it travelled as 6,618 hexadecimal characters inside JSON. A proposal repeated the signature of every vote that decided the block before, 30 of them, which every node had been sent seconds earlier. And each node's traffic report for the website repeated the node's key and its wallet's signature every minute.

**What 1.9.0 does** (`src/p2p/node.js`, "Packed frames"). All of it happens between a message and the link's encryption. Unpacked, a vote, a proposal or a block is byte for byte what it was, with the same ID and the same checks; nothing on the chain changes; and a node on an older release is sent everything as before.

- **A signature travels as its bytes.** Long hexadecimal text is sent as the bytes it stands for and written out again on arrival. A vote: 6.9 KB on the wire become 3.45 KB.
- **A proposal names the signatures instead of repeating them**: "the 6,618 characters at this place in the vote with this ID", for a peer that was sent that vote. With 30 validators a proposal of 218 KB becomes about 10 KB. A decided block goes the same way to a node that is not a validator, and a traffic report copies the node's key and wallet signature from its report of the minute before (13 KB become 4).
- **The rest is deflated** (DEFLATE, as in zip), starting from the words that votes, proposals and tellings are made of.
- **One telling a link instead of two.** Under 1.8.0 two nodes that both had a vote each told the other so. Now one end of a link names a message first, and the other waits 150 ms and says nothing if the message was named to it meanwhile. Which end goes first is decided by the message and the two node IDs, so each does it for half of them. A node that depends on what one peer tells it, because it is not linked to a vote's maker, is told everything at once by that peer after the first message that was late for it, a minute at a time.

**What a packed message may cost the node that takes it.** A node passes a vote or a proposal on before consensus has judged it. So anything that makes a message cheap to send and large on arrival would make it cheap to have rubbish carried to every node. That is kept as it was:

- **Only votes, proposals, decided blocks, traffic reports and tellings are packed**: what is public and the same for every peer. Nothing that is for one peer alone goes through a compressor (tunnel frames, cells of the private route, VPN packets, requests and their answers), so the size of what is sent says nothing about a secret. A packed frame with anything else in it closes the link.
- **DEFLATE may make a message four times its size and no more** (what nodes pass on packs to between a half and three quarters). A peer that sends one that grows further is disconnected.
- **A message put together from copies is taken only when nobody but the right validator could have made it.** Such a message is twenty times what was sent for it, and one made to that end could be hundreds of times. For a proposal: the validator whose turn it is has signed it, the block's hash covers every part of it, the message is to the byte what a node writes for that proposal (no field more, no space, the signatures in small letters), and it is the first for its round. For a traffic report: both its signatures, the same strictness, once in twenty seconds a node. A decided block from copies is passed on to nobody until the chain has taken it. Anything else is dropped and asked for whole, which costs its sender every byte, as before 1.9.0.
- **A link has an allowance**: 4 MB at once and 1 MB a second put together from copies, 64 MB and 16 MB a second unpacked in all.

**Measured** (`tools/gossip-cost.js`, the same setup as for 1.8.0: validators on one machine, each its own node with real links and real signatures; a block every 4 seconds):

| | 1.7.2 | 1.8.0 | 1.9.0 |
|---|---|---|---|
| 10 validators, 9 links each: sent by a node for a block | 2,124 KB | 201 KB | 76 KB |
| 30 validators, 23 to 29 links each: sent by a node for a block | about 20 MB (the main network, measured live) | 671 KB | 247 KB |
| ... in a day | about 420 GB | 14.8 GB (9 to 24 GB, by how often the node proposed) | 5.5 GB (4.6 to 6.4 GB) |
| ... as a rate | 39 Mbit/s | 1.4 Mbit/s | 0.5 Mbit/s |

- What is left with 30 validators: the votes 80% (197 KB, of which 192 KB are the 58 signatures themselves), the telling 11%, the traffic reports 5%, the proposal 4%. Less than this needs smaller or fewer signatures, which would be a change to the chain's rules.
- **A validator with a large stake no longer pays for it.** Under 1.8.0 one that proposed 15% of the blocks sent 2.7 Mbit/s and one that proposed 25% sent 3.9, because a proposal went whole to every peer. Now they send 0.57 and 0.63 Mbit/s.
- Blocks come as fast as before (seven validators, all linked, at a block time of half a second: a block every 0.50 s; 30 validators at 4 seconds: 60 blocks in 243 seconds, none needing a second round).
- The telling is measured too high here. The 30 nodes of the measurement share two processor cores, and when they are all busy with one vote a telling that was held back often goes out before the other end's arrives: a quarter of them were dropped where half should be. With 10 validators on the same machine half were (78 of 159 a block). On a slow link, more than about 135 ms from end to end, both ends tell as under 1.8.0.
- A node that is behind (its chain has not reached the block a proposal is for) is sent proposals whole, as under 1.8.0, until it has caught up: it cannot judge them yet.

**With older releases.** One validator at a time, as before; the saving comes as the network updates. Between a 1.9.0 node and a 1.8.0 node everything goes as under 1.8.0, and a node on 1.7.2 or older is still sent everything whole. Six validators at a block time of half a second, real code of both releases (`scripts/gossiptest.js --old`): with three on 1.8.0, about 100 KB a node and block, falling to 42 KB as the three were stopped and started on 1.9.0 one after the other. With three on 1.7.2: about 570 KB, then 430, 255 and 42.

- `--plain-gossip` makes a node tell and be told as 1.8.0 did, with nothing packed and every telling at once: for finding a fault, should there be one. (`--flood-gossip` still sends everything whole.)

**`--rate-limit` and `--daily-limit` with 1.9.0.** Blocks and votes now take 0.5 Mbit/s of a node's line with 30 validators, so a limit leaves much more. What it leaves for tunnels and cover traffic, of what the node sends (each node's recorded traffic run through the limiter itself):

| `--rate-limit` | A validator or webhost with an ordinary stake (blocks and votes: 0.50 Mbit/s) | A validator that proposes 15% of the blocks (0.57) | 25% of the blocks (0.63) |
|---|---|---|---|
| 1 | 0.5 (0.4 in its worst ten seconds) | 0.4 (0.3) | 0.4 (0.2) |
| 2 | 1.5 (1.4) | 1.4 (1.3) | 1.4 (1.2) |
| 3 | 2.5 (2.4) | 2.4 (2.3) | 2.4 (2.2) |
| 5 | 4.5 (4.4) | 4.4 (4.3) | 4.4 (4.2) |
| 10 | 9.5 (9.2) | 9.4 (9.1) | 9.4 (9.1) |
| 20 | 19.5 | 19.4 | 19.3 |

- **Lowest sensible setting: 2 Mbit/s for any validator or webhost** (it was 5, and 10 for a validator that proposes a large share). At 1 the chain's own traffic still fits, with nothing standing still, and half the line is left. A webhost whose customers stream video still wants 20 or more: a customer gets what is left.
- The matching `--daily-limit`, which counts sent and received together: 15 GB or more (11 GB are blocks and votes; it was 40 GB, of which 30).
- A hosting plan with a monthly traffic allowance: 30 validators cost a node about 0.33 TB a month in both directions together (0.9 TB on 1.8.0, 25 TB on 1.7.2).
- These figures are for 30 validators and grow with their number, and they hold once the network runs 1.9.0.

**Checked by** `scripts/gossiptest.js` (18 checks, five of them new): what a vote, a proposal and a traffic report go out as, and that each comes out byte for byte; a frame that copies from a message the taker lacks (or has other bytes of) comes to nothing and is asked for whole; who is sent what; the four bounds above, each taken out of the code in turn to see the check fail; telling held back, on stand-ins and on real links (of two nodes that both got 40 messages, 40 tellings went and 40 were never sent, and a node behind one of them got every message); on four real validators a true proposal taken as copies, with and without payments in its block, 19 ways of changing one and 7 of changing a traffic report refused, and rubbish made of true signatures put together, found not sound and passed on to nobody; and the published 1.8.0 and 1.7.2, their own code, as validators beside this release. `tools/fuzz.js` has a target for packed frames in which a second reader of the format, written out plainly, must agree with the node on every frame, changed and hand-made ones included.

**What it does not cover**

- A vote is still its signature, 3,309 bytes, and a node is sent 58 of them for a block. ML-DSA-44 for validators' votes would be 2,420 bytes at a lower security category, and no standardised post-quantum scheme folds many signatures into one. Both would be changes to the chain's rules, for the validators to vote on, and neither is proposed here.
- Hexadecimal text is read in small letters and capitals alike, so a vote can be written in more than one way that verifies, each a frame of its own to the nodes that pass it on. That was so before, and each such frame costs its sender its full size. Where size and cost part, in frames from copies, only the one way of writing is taken.
- A node that depends on a single peer for what it is told gets about one telling a minute 150 ms late.

### A VPN page, a new look, and three faults put right (1.9.0)

**The VPN has a page of its own in the app.** It was a panel under Mesh that said "connected" and little else. The page says:

- **Where this computer's traffic leaves from**: the country the webhost states, its address and its Umbra address, when the tunnel opened and when it closes (each lasts a random 2 to 6 minutes), what your provider and what websites see of it. The country is the one the webhost's operator declares (`--region`): Umbra looks nothing up, so no outside service learns which webhost you use. A webhost that states none is shown by its label. **Webhost operators: set `--region <CC>`**, or customers see no country for you.
- **The last half hour**, one box a stretch: through which webhost, held by the kill switch, or direct from your own address. The last is shown in red, because it is the one that matters: with the VPN on and the kill switch off, traffic leaves directly between two tunnels.
- **The tunnel's traffic, live**: megabits a second down and up with the last minute as a graph, totals for this tunnel and since the VPN was turned on, packets, and what was dropped or in error on the way.
- **By kind and "kept in"** (Linux, with the firewall): how much of it was TCP, UDP and DNS, and how many packets tried to leave around the tunnel and were stopped.

These are counts and nothing else. They are the counters the system keeps for the tunnel interface like for any other (`/sys/class/net/umbra0/statistics`, `netstat -ib` on macOS), and counters in the helper's firewall. No packet is opened, no address or port of anything you connect to is seen or kept, nothing is written to disk or sent anywhere, and the page asks only while it is open. A webhost has no such view of its customers.

**To get the counts by kind, install the VPN helper again** (the page offers "Update VPN helper"; it is helper version 3). An older helper keeps working as it did: the page then shows everything but those two figures. On macOS there is no firewall next to the tunnel yet, so there are none there.

**A new look.** Black ground, corners cut at 45 degrees, hairlines, gold for what is live and yours. Three typefaces are bundled with the app under the SIL Open Font License (`renderer/fonts`, each with its licence text): Chakra Petch, Instrument Sans and JetBrains Mono. Nothing is fetched: the page's content policy allows only the app's own files.

**Three faults put right.**

- **The wallet RPC left a deposit unswept** (every release since 1.4.7). When a second deposit reached an address before the sweep of the first was in a block, it stayed on that address until someone paid the address again, or `sweepdeposits` was called. The deposit was listed and credited as always, and nothing was lost: it only did not move to the main account. Now the address stays marked until the earlier sweep is in a block, and is swept again then; and the first sweep after a start looks at every deposit address once, so nothing stays behind because the service was stopped. **Exchanges: update, and what was left on deposit addresses is swept at the first block after the start.**
- **A node handed over at most 50 messages a second to a peer that asked for them** (1.8.0). Votes that are passed on by telling fell under the limit meant for answers that cost work (blocks, proofs). With today's 31 validators nobody reaches it. A node with a single link would have, at about 80 validators, and would then have missed votes. What a node told a peer of it now always hands over, once; the limit is for what a peer asks without having been told.
- **macOS: a change of webhost named the tunnel wrongly.** WireGuard's own command knows the tunnel there by its `utun` name only, and the helper called it `umbra0` when it moved the tunnel to the next webhost or cleared it for the kill switch. The helper now reads the name the way it already did for routes. This part is checked with stand-ins for the commands; it has not been run on a Mac.

**Two checks of the route test that could fail without a fault** (they did, once each, on the test machines after 1.8.0 was merged): one counted the transactions waiting at a node, and every 25th block all webhosts claim their receipts at once; the other waited a minute for two cover cells that come at random moments. The first now looks at what the transactions are, the second waits for the cells.

### A thirtieth of the traffic between nodes, and a constant bandwidth limit (1.8.0)

**What was wrong, in every release up to 1.7.2.** A node sent every vote, every proposal and every decided block whole to every node it is linked to, and each of those sent it on to all of theirs. A vote is 6.9 KB on the wire (an ML-DSA-65 signature, written in hexadecimal inside JSON), a block takes two votes from every validator, and a proposal carries the signatures that decided the block before it. So with V validators whose nodes keep P links, each node sent 2 x V x P votes and P proposals for every block, nearly all of them to nodes that had them already. That grows with the validators times the links:

- With the seven launch validators it was about 1 MB a block for each node, 20 GB a day.
- On 24 December 2026, with 31 validators and each node linked to some 25 others, the main network's nodes each sent 4.9 MB a second and received as much: 39 Mbit/s, about 420 GB a day in each direction (`/api/traffic`, 28 nodes reporting). 96 to 99% of it was the chain's own traffic. The node behind the public API, with 31 links, sent 31.9 GB in about 85 minutes.

Nothing in a node's settings could lower that: `--daily-limit` holds back cover traffic and tunnels, and blocks and votes are never held back.

**What 1.8.0 does** (`src/p2p/node.js`, `src/network/gossip-ids.js`; nothing on the chain changes, every vote and block is the same bytes as before, and a 1.8.0 node works with older ones):

- **A node tells its peers which votes, proposals and blocks it has**, by an ID of 22 characters, instead of sending them. A peer that lacks one asks for it and is sent it, once. What a validator makes itself, its own proposal and its own votes, it still sends whole to all its peers at once. On a well-connected network every vote therefore arrives once, straight from the validator that made it, as fast as before, and the telling costs some 30 bytes a link.
- **Nothing is taken on a peer's word.** The ID of a vote or proposal is a hash of its bytes, and what arrives is checked exactly as before. A vote that a validator sends again when a block takes long (1.7.1) has the vote's ID, so a node that has the vote does not fetch the copy, and one that missed it does: a node that has it tells it once more to the peers that have not shown they have it.
- **A decided block goes by its height and hash**, and a node tells of it, and keeps a copy for those that ask, only once its own chain has taken the block; the copy is its own. A copy that is only passing through is neither kept nor told of, so nobody can make a node hand out a bad copy under a good block's name.
- **A peer that tells and does not send when it is asked** costs a node one wait of 0.4 seconds: the node asks the next peer that has the message, and from then on asks that peer last (what counts against it halves every minute and is taken back as it sends what it is asked for). Between peers that have kept their word a validator's node is asked first, then one at random. Having stake buys no place in front of a peer that keeps its word.
- **A proposal that is already on its way is not fetched a second time.** A proposal is hundreds of kilobytes, and a far node is still receiving it from the validator that made it when nearer nodes tell of it. Of a large message a node therefore also says how many bytes it has, and a node that is told looks whether a frame of that size is arriving and half here; if so it waits for it, twice 0.4 seconds at most.
- **Older releases are sent everything whole, as before**, and what they send is taken as before; they are never told or asked anything. A network may be part old and part new for as long as it likes.
- `--flood-gossip` makes a node send and take everything whole, as every release before did: for finding a fault, should there be one. `--max-peers <n>` sets how many links a node keeps (24, as before).
- The status line of `scripts/node.js` now shows what the node sent and received since the line before: `net 1.31 out 1.36 in Mbit/s`.

**Measured** (`tools/gossip-cost.js`: validators on one machine, each its own node with real links and real signatures; a block every 4 seconds):

| | 1.7.2 | 1.8.0 |
|---|---|---|
| 10 validators, 9 links each: sent by a node for a block | 2,124 KB | 201 KB |
| 30 validators, 23 to 29 links each: sent by a node for a block | about 20 MB (the main network, measured live) | 671 KB |
| ... in a day | about 420 GB | 14.8 GB (9 to 24 GB, by how often the node proposed) |

- What is left with 30 validators: the proposal 31%, prevotes 29%, precommits 29%, the telling 6%, the nodes' traffic reports for the website 4%. A node receives what it sends: 670 KB a block, 1.4 Mbit/s each way.
- **A validator with a large stake sends more**, because it proposes more often, and a proposal goes to every peer at once: 218 KB to each of 26 peers, 5.6 MB. One that proposes 15% of the blocks sends 2.7 Mbit/s (29 GB a day), one that proposes 25% sends 3.9 Mbit/s (42 GB a day). What they receive is the same 1.4 Mbit/s.
- It now grows with the number of validators, not with validators times links: about 0.045 Mbit/s for each validator in the set.
- Blocks come as fast as before (seven validators, all linked: a block every 0.50 s in both releases at a block time of half a second). A node that is not linked to a vote's maker gets the vote a moment later: it waits 80 to 120 ms for it to come by itself and then asks. A ring of eight nodes with two links each, where a vote crosses up to four hops by telling and asking, still makes its block every second at a block time of one second.

**Updating to 1.8.0.** One validator at a time, as for 1.7.1: stop it, update, start it, wait until its height follows the others'. The saving comes as the network updates: a 1.8.0 node still sends everything whole to each peer on an older release and gets everything whole from it. Six validators, three of them on 1.7.2's own code: 590 KB a node and block; then 477, 316 and 116 KB as the three were stopped and started on 1.8.0 one after the other, all six signing at every step. Nothing on disk changes, so a node can be put back on 1.7.2 at any time (tested: one of the six, on the folder it had). The same was run with the code of 1.4.9 and of 1.7.0 in place of 1.7.2's: one chain, all six signing at every step.

**A constant bandwidth limit: `--rate-limit <Mbit/s>`** (`src/network/bandwidth.js`). How fast the node sends, and how fast it receives, on average. It counts what the daily limit counts (peer links, tunnels, decoy visits) and also what a webhost's VPN customers send to the internet and get back through it, which the daily limit leaves out.

- **Blocks, votes and transactions are never held back**: a validator held back would be jailed. The limit works on the optional traffic, which gets what the rest leaves: customers' VPN packets are passed on only while there is room and dropped otherwise (their connections slow down as on any slow line), chaff and filler frames wait, decoy visits wait, and when nothing has been left for ten seconds the node takes no new customer tunnels until there is room again.
- **The limit holds on average over a minute or two, not second by second.** A proposal is megabytes sent at once. The node makes up for it by letting optional traffic run a little slower for the next minutes instead of stopping it: a customer's download slows down, it does not stand still.
- Where blocks and votes alone take more than the limit, the limit is a target the node steers by and not a cap: it then only switches tunnels and cover traffic off. The status line says what is left: `net 3.92 out 4.10 in Mbit/s (limit 5, 3.7 for tunnels and cover)`, or `(limit 2, no room)`.

What a limit leaves for tunnels and cover traffic, of what the node sends, with 30 validators all on 1.8.0 (each node's recorded traffic run through the limiter itself, beside optional traffic that takes all it is given). **With 1.9.0 blocks and votes take a third of this, and the lowest sensible settings are lower: see the table in the 1.9.0 section above.**

| `--rate-limit` | A validator or webhost with an ordinary stake (blocks and votes: 1.4 Mbit/s) | A validator that proposes 15% of the blocks (2.7) | 25% of the blocks (3.9) |
|---|---|---|---|
| 2 | 0.7, with standstills of most of a minute | nothing | nothing |
| 3 | 1.7, standing still for some seconds when it proposes | 0.3 | nothing |
| 5 | 3.7 (2.0 in its worst ten seconds) | 2.3 (1.5) | 1.1, with short standstills |
| 10 | 8.7 (7.1) | 7.3 (6.6) | 6.1 (5.1) |
| 20 | 18.7 | 17.3 | 16.1 |

- **Lowest sensible setting: 5 Mbit/s for a validator or webhost with an ordinary stake, 10 Mbit/s for a validator that proposes a large share of the blocks.** A webhost whose customers stream video wants 20 or more: a customer gets what is left. Below about 2 (4 for a large validator) the limit does nothing but switch tunnels and cover traffic off.
- The matching `--daily-limit`, which counts sent and received together: 40 GB or more for an ordinary stake (30 GB are blocks and votes), 70 GB or more for a large validator.
- These figures are for 30 validators and grow with their number. And they hold once the network runs 1.8.0: while most validators are on an older release, blocks and votes take about 39 Mbit/s, and any limit below that leaves nothing.
- What reaches a node it cannot refuse. A sender slows down because its packets are dropped, so what a webhost receives for its customers follows the limit with a little delay rather than obeying it.

**For operators**

- No setting is needed for the saving: update, and it is there for each peer that has updated too.
- A hosting plan with a monthly traffic allowance: 30 validators cost a node about 0.9 TB a month in both directions together on 1.8.0 (1.7 TB for a validator that proposes a quarter of the blocks), where 1.7.2 cost 25 TB.
- The status line shows the node's own rates; `/api/traffic` shows the whole network's.

**What it does not cover**

- A vote is still 6.9 KB. Written as bytes instead of hexadecimal in JSON it would be half that, and a proposal need not carry the last block's signatures to nodes that have them as votes already (207 KB of a proposal's 218 KB with 30 validators). Both change the messages between nodes and are left for a later release. (1.9.0 does both, without changing the messages: see above.)
- A validator's own proposal still goes to all its peers in one burst.
- On a network with few links per node, a vote takes 0.1 to 0.2 seconds longer for every hop that has to ask for it.
- A node's peers have always known its wallet address (it proves it when a link opens), so that a validator sends its own votes whole and others' by telling shows them nothing they did not know.
- `--rate-limit` is for servers started with `scripts/node.js`. The desktop app has no such setting.

**Checked by** `scripts/gossiptest.js` (13 checks; real nodes on real links): the IDs; junk and floods of IDs from a peer; a vote that comes round again; a peer that tells and never sends, a validator's node or not; a decided block told of only by nodes that have it, in their own copy; seven validators flooding and telling, side by side (137 KB against 987 KB a node and block, no frame twice against 5,400 in twelve blocks, the same block time); three that flood with four that tell; a ring of eight; a node in the ring that never sends what it is asked for; a node without stake that follows the chain; a chain that stands still, where votes are sent again and nobody fetches one twice; a validator stopped and started; and, with `--old`, validators running 1.7.2's own code beside this release's, updated one after the other and one put back. `scripts/ratetest.js` (3 checks): the limiter on a clock the test moves (optional traffic gets what the chain leaves and both add up to the limit, a burst is made up for without a standstill, what is owed is bounded), and a webhost limited to 4 Mbit/s on a real network of four validators with a customer sending 88 Mbit/s through its VPN: everything the node sent kept to about 4 Mbit/s (3.8 to 4.2 in five runs), chaff and decoy visits waited, new tunnels were refused after ten seconds and taken again afterwards, and its validator signed every block meanwhile (33 of 33). `tools/fuzz.js` has a new target, `gossip`: what a peer tells, asks and sends, random and changed.

**A test that failed on GitHub once.** The restart test's step with four nodes on real links (1.7.1) timed out on the Node 22 machine when 1.7.2 was tagged: it waits for all four validators to stop in the middle of one block, and the block it chose was one whose proposal went out after the others had given up waiting for it, so nobody stopped. It now chooses only a block nobody has voted in yet, and gives up a block that goes by or cannot be decided any more and takes a later one (the validators it had stopped come back as restarted nodes do). Nothing in the app was at fault.

### A node that started from a checkpoint (1.7.2)

- **Its status no longer stops with "Cannot read properties of null (reading 'height')".** A node that joined by state sync has no blocks below its checkpoint, and `recentHeaders` (`src/core/chain.js`) gave an empty place for each of them. The node's status (`engine.js`, the block times) read a height from the first such place. The list now ends at the first block the node doesn't have; the public status (`/api/status`, its average block time) and the list of recent blocks used it the same way.
- Found by an operator right after a state sync at block 129,000. Checked by a new feature check: the headers a synced node has, newest first, and no empty places. With 1.7.1's code that check fails with the same error.

### Validators that are stopped and started again (1.7.1)

**What was wrong, in every release up to 1.7.0.** A validator kept in memory what it had signed for the block being decided, and the block it was locked on. Started again, it knew neither. That did little harm while the chain ran: the network had decided that block by the time the validator was back, and nodes take no votes for a block that is decided (the validator could still sign a second vote for it, which only a node that had kept the first one on purpose could have used). It did harm when the chain stood still meanwhile (validators with a third of the stake or more stopped at the same moment), because then the validator came back into the block it had left:

- **It voted there a second time.** Where its second vote was not the same as its first (it had prevoted the block, and now, with no proposal in hand, prevoted nil), every node that still held the first one reported it. The chain takes 5% of the stake for two different votes and removes the validator: here for a restart.
- **The chain could stay where it was.** The validators that had stayed were locked on the block: they had seen 2/3 of the stake prevote for it. The ones that came back could not check that lock (the rule asks each validator for the prevotes of that round, and nobody sent them again), so they refused the block when it was proposed again; and the locked ones refused every other block. With two against two, or four against three, no block had 2/3. It stayed so until every validator had been restarted.

The network test found it: its step "two validators come back" failed on a slow build machine. With four validators both parts happen whenever two are stopped right after their prevote; `scripts/restarttest.js` runs that against the code of 1.4.9 as a control.

**What 1.7.1 does** (`src/consensus/journal.js`, `src/consensus/tendermint.js`; nothing on the chain changes, the messages between nodes are the same, and a 1.7.1 validator works with older ones):

- **Every proposal and vote is on disk before it is signed**: one line in `consensus/<chain>.<address>.signed` in the data folder, flushed to the disk first. Started again, the validator goes on in the round and the step of its last signature. It signs nothing a second time (asked again, it signs the same content again), and nothing for a round or step it has left.
- **The block it is locked on is on disk too**, with the proposer's signature and the prevotes that made the lock (`consensus/<chain>.<address>.valid`), written before it precommits the block. Started again, it is locked as it was, and holds the block and the proof.
- **A block that is proposed again goes out with the prevotes that allow it.** Validators that were not there in that round, or have been restarted since, can check it and vote for it.
- **When another validator's node connects**, a node sends it its last proposal and votes for the block being decided at once. (While a chain stands still, the waits between re-sends grow to half a minute, and a validator that has itself just started sent its votes before anyone was linked to it.)
- **A validator that is catching up signs nothing**: not for a block its chain already has, not while blocks it fetched are being checked and applied, and for a moment after each batch when the node it came from has more (two seconds on a network with blocks every four; never longer than half a block's time, so that a node which hands a validator each new block and claims to have more cannot keep it from the next vote). One that starts with no record yet (the first start of 1.7.1, or a data folder made anew) signs nothing for its first ten seconds either. Such a validator may have voted before at the blocks it passes: with this key on another machine, or before its data was lost.
- **No vote is skipped for good.** While a validator holds its votes back for a moment (those ten seconds, a batch of fetched blocks), it takes no step in the block either, and a vote that could not be signed at its moment (the node was applying fetched blocks, or the record could not be written just then) is made as soon as it can be, if the round is still the same. With exactly 2/3 of the stake online, a vote that is never cast would leave the other validators waiting for it.
- **A validator that cannot open its record does not vote**, and the node's status line says so (`NOT VOTING: ...`). One whose record is damaged votes again from the first block the record cannot have covered.

**Updating to 1.7.1.** One validator at a time: stop it, update, start it, and wait until its height follows the others' before you stop the next, so that the chain keeps running (five of seven validators online). The first start has no record of what the validator signed under the older release. It signs nothing for its first ten seconds, in which a node on a running chain catches up; on a chain that stands still, the old risk stands for that one restart. After that, a restart is safe whatever the chain is doing. The part that keeps a chain from getting stuck works once the validators that *stay* run 1.7.1 (they send the proof); the part that keeps a validator from voting twice works for each validator on its own.

**For operators**

- The `consensus` folder belongs to the validator's key. Leave it where it is when you clear the chain data (`db`), and take it along when you move the data folder.
- **Never run one validator key on two machines at once.** No record can prevent two different votes then. To move a validator: stop the old node for good, then start the new one, with the `consensus` folder if you can. Without it the new node waits ten seconds and signs nothing while it catches up, which covers the blocks it passes, not a chain that stands still at the block the old node last voted on.
- A disk restored from an older snapshot holds an older record. Start such a validator only while the chain is running.
- Each block costs a validator four or five small flushes to the disk: a few milliseconds on a solid-state disk. On four validators in one process, empty blocks as fast as they go, a block took 22 ms where it took 16.

**What it does not cover**

- A block with more than 1,000 payments is written a quarter of a second after the lock, and not at all if it has been decided by then, as nearly every block has: writing 80 MB before every precommit would cost a full network several percent of its speed. A node that is stopped in the usual way writes it on its way out. One that is killed in that quarter second knows the hash of its lock and not the block, and waits until a validator that has the block proposes it again. If validators with a third of the stake are killed in the same quarter second, and no other validator holds the block, they wait for good: remove their `.signed` files then, which is the state every earlier release was in after any restart.
- A validator keeps its own votes and the proof of its lock, not every vote it received. In a block that has taken several rounds, if some validators are lost for good at the same moment as the others are restarted, the others can end up waiting in different rounds. The paper this follows assumes that a validator forgets nothing; keeping every vote would be megabytes a block.
- While some validators run an older release, one of those can still vote twice after a restart, and a 1.7.1 validator cannot make it check a lock it has lost its own vote for.

**Checked by** `scripts/restarttest.js` (14 checks; consensus instances in one process, on a network the test controls, with every signature of every validator in every one of its lives checked against two rules: never two different things for one slot, never anything for a step it had left). The control with 1.4.9's code: the chain stays where it is, and the nodes report second, different votes (two dozen reports and more in the six seconds the test watches). With 1.7.1: two of four come back to two that are locked, and the locked block is decided within a few seconds; all four stopped in the middle of a block, two of them locked, one as if killed between writing the block and recording its precommit; one validator restarted after its proposal, its prevote and its precommit while the chain runs; a block in its third round; a record that cannot be opened, and a damaged one; the first start with no record, of one validator and of all four at once; three of four validators online, each unable to sign for a moment again and again (as a node that applies fetched blocks, and with a record that cannot be written), where every vote that fell into such a moment was made after it; a validator 14 blocks behind, with and without its folder; four whole nodes on real links, stopped while a block with payments in it is being decided, which come back with empty mempools, take the block from the disk of a validator that was locked on it and fetch its payments from that node; 1.4.9 and 1.7.1 validators on one network; and runs in which seven validators are stopped at random moments (also between the record of a vote and its sending) and started again while one message in twelve is lost. Thirty such runs of 20 seconds outside the test suite: 1,691 stops, 409 of them between the record of a vote and its sending, 1,436 blocks, never two blocks at one height and never a second vote, and the chain went on each time. Three such runs with 1.4.9's code: second votes in each, and in one the chain stayed stuck. On real nodes with the crypto slowed to twice a build machine's, where the recovery step had stopped for good at the second attempt, it passed six times of six. The upgrade test from 0.6.2 (`tools/upgrade-from-062.js`) is what showed, while this was being written, that a validator must take no step while it holds its votes back: a single validator on its first start of 1.7.1 let its turn pass in silence and then waited for itself.

### Private payments leave through chance tunnels (1.7.0)

A proof hides who paid whom on the ledger. It did not hide the wallet from the node it handed the payment to: a wallet sent its payments on its own links, and a link begins by naming the wallet. Those nodes learnt "this address made a private payment at this moment". From 1.7.0 they do not see that. Nothing on the chain changes, and 1.7.0 talks to every earlier node.

**How a payment between notes leaves now** (`src/network/route.js`, `src/network/onion.js`; the design, with what it does not hide, is PRIVACY-DESIGN.md section 9):

- The wallet wraps the payment three times: for the webhost its chance tunnel is with at that moment, and for two more it draws evenly from the registered webhosts. Each layer is an ML-KEM-768 encapsulation to that webhost's on-chain key, HKDF-SHA256 and AES-256-GCM.
- The cell goes into the tunnel. Tunnels open by chance as before; the wallet does not open one because it has something to send. A payment waits up to 75 seconds for one, usually a few.
- Each webhost opens its layer, holds the cell for a random time, and passes it on: a second or two at the first and the last, and 15 seconds on average (a minute at most) at the one between, so that a payment's block says little about when its cell left and cells leave the second webhost in another order than they came. The third finds the payment and hands it to its own node, which checks and announces it like any other. A payment by the route so takes about twenty seconds longer than one sent the usual way, and up to a minute.
- So the first webhost sees the wallet and not the payment, the last sees the payment and not the wallet, the one between sees neither, and the other nodes the wallet is linked to see nothing of it.
- The wallet watches for its payment in a block, as it reads the chain anyway; it asks no node about it. Not there after a minute and a half: again, as a new cell by other webhosts, three times in all. A payment that still has not arrived is reported as not sent. It is never sent the usual way once it has gone into the route (a webhost that wanted to know who sends a payment would otherwise only have to drop it); its notes stay held until its last cell has expired, a quarter of an hour at most, and are free again after that.
- At random moments (every 20 minutes on average) a wallet sends a cell that holds nothing, the same way: about 13 MB a day for a wallet that stays online. Sending a cell then does not mean having paid.
- **Quiet sending** (a choice, below): a payment does not leave when it is made, but in the place of the wallet's next cover cell, at the moment and in the size that cell would have had, and every cell of that wallet asks the second webhost for a hold of two minutes on average (eight at most). The cells such a wallet sends are the same whether it pays or not. The price is a wait of 20 minutes on average with the wallet left open; a payment that has not left can be taken back.
- A payment between notes now says the day it was made and nothing finer. That time is part of every transaction; to the millisecond it would say how long a payment had been on its way.
- A webhost's public traffic report (the website's map) leaves cells out of every figure. Counted there, the reports of a few minutes would show which webhost passed a cell to which.

Coins moved in from the public balance show the wallet's address in any case and go the usual way. Public payments are unchanged.

**Settings** (`network.json`; the command-line wallet also takes `--route prefer|require|off` for one run):

- `"privateRoute": "prefer"` is the default: by the route when one can be had, and the usual way when none can (no linked webhost passes cells on, fewer than two are known, or no tunnel opens within 75 seconds); the log says which and why. `"require"`: by the route or not at all (the payment is reported as not sent, and nothing is spent). `"quiet"`: quiet sending, as above; never the usual way. `"off"`: as before 1.7.0.
- `"routeHops": 2` to `4` (default 3). `"routeCover": false` for no cover cells (not with `"quiet"`); `"routeCoverMinutes"` for their average gap, which is also how long a quiet payment waits on average. `"routeHoldSeconds"` (15) and `"routeQuietHoldSeconds"` (120): the second webhost's average hold, 0 to 120. Leave these as the network has them: the second webhost reads the hold, and a wallet that asks for another than the rest stands out there.
- The app has the same choice under Wallet > Private payments (by the route when there is one, by the route only, quiet, the usual way). It is kept with the wallet, holds after a restart whatever `network.json` says, and cannot be changed while a payment is on its way. The page shows the state of the route, each payment says how it left, and a quiet payment that has not left has a "Take it back" button. `node scripts/wallet.js private` shows the state as well; a command that pays and ends cannot wait for a cover cell, so the command-line wallet counts `"quiet"` as `"require"`.

**Webhosts: update, nothing else.** A webhost on 1.7.0 passes cells on, with the key it registered. It does not when it runs `--plain`, is over its daily bandwidth limit (`--daily-limit`), or has `"routeRelay": false` in `network.json`. Limits: four cells at once from one customer and then one every ten seconds; forty at once from another webhost and then one a second; sixty payments a minute handed to its node; 64 MB of cells waiting, a quarter of it at most from any one webhost; a customer's cell is held for ten seconds at most and a webhost's for eight minutes, whatever it asks; a cell whose expiry passes while it waits is dropped. Two webhosts that pass cells on may be linked beyond `maxPeers` (eight links more at most). Passing cells on is not paid: a customer's receipt is for its tunnel, as before, and cells are deliberately not counted in it. What it costs: a cover cell is received by three webhosts and sent on by two, so each wallet that is online all day adds about 65 MB a day to the webhosts' traffic, all of them together; it counts towards `--daily-limit` like everything else. `--metrics-port` shows the cells a webhost took, passed on, handed to its node and refused (`umbra_route_cells_total`).

**A route needs at least two webhosts on 1.7.0 that are registered at different hosts**; with three it uses three. Until then wallets send the usual way (`"prefer"`) and say so.

**What to know before relying on it**

- While few wallets are online, the first webhost can guess: it saw a wallet hand over a cell, and a private payment turned up soon after. What stands against the guess is every other cell that any wallet sent while the second webhost held this one. With 100 wallets online that is one or two cells, and the guess is right four times in nine; with 1,000 it is right one time in fourteen. With quiet sending, whose hold is eight times as long: one time in eleven, and one in a hundred. No setting replaces wallets that stay online.
- Without quiet sending a payment leaves in a cell of its own, when it is made: a wallet that was opened a minute ago and sends a cell has all but said that it is paying. Quiet sending is the answer to that, for a wallet that stays open.
- A payment that was given up did not arrive in time. A webhost that kept it could still hand it to the network later, until the notes it spends have been spent on something else: a private payment has no expiry of its own. The wallet puts its records right if that happens.
- Webhosts that work together can match a cell to a payment by time, and with all three they know. **While one operator runs every webhost, that operator can do this.** The protection is as good as the webhosts are independent.
- The command-line wallet connects, pays and leaves, so its cell is almost certainly a payment. For the cover to mean anything a wallet has to stay online: the app, or `wallet.js watch`.
- With `"prefer"`, a wallet that is told there is no route sends the usual way. A wallet all of whose nodes belong to one party can be told that. `"require"` refuses instead.
- It is new code that no outside reviewer has read.

**Links between nodes.** Two nodes that dialled each other at the same moment each kept the link that came up first on its own side, which need not be the same one: both links could be closed, and the two would dial again in step. They now both keep the link that the node with the lower ID opened. (Seen on a test network of six webhosts on one slow machine, where one pair never stayed linked; a webhost that dials the next webhost of a cell makes such meetings likelier.)

**Checked by** `scripts/routetest.js` (29 checks): the cell format against a second writer made from its description; one bit changed in each part of a cell; what a webhost takes, refuses, limits and how long it holds; which webhosts a wallet picks and when it gives up; the hold a wallet asks for; quiet sending, cell by cell; what a traffic report leaves out; two nodes that dial each other at once; and six webhosts with light wallets and full nodes on real links, where every node gets the payment from a node and none from the wallet that made it, where a payment that every webhost drops is given up without ever being sent another way, and where a quiet wallet's payment leaves in the place of a cover cell and one that was taken back never reaches a node.

### Looking like a browser, and a firewall next to the VPN (1.6.0)

A review of what the app shows a network that is watching, and of what the system VPN lets past it, found four things. Each is fixed here; none of it changes the chain, and 1.6.0 talks to every earlier node.

**Disguised links are made by the browser engine (desktop app).** A disguised link is HTTPS to a webhost's website, with a WebSocket inside. The HTTPS was made by Node, and the first message of TLS (the "ClientHello") says who made it: Node's had 9 cipher suites and 12 extensions, and none of the random filler values every Chrome sends. It matched neither Chrome nor any other Node program, so a network that looks at greetings could pick Umbra's links out by it (as a JA4 fingerprint: `t13d0912h1_f91f431d341e_2c481c11c48b`). Decoy visits had the same problem with another greeting.

- The desktop app now opens these links in a hidden, sandboxed page of its own browser engine (`src/app/link-window.js`, `renderer/link.js`): TLS and the WebSocket are Chromium's own, from the first byte to the last, post-quantum key exchange included. Decoy visits go through the same engine (`session.fetch`).
- The rule from 0.6.2 still holds: a link goes to exactly the address that was routed around the VPN. The page's connections pass through a local relay in the app (`src/p2p/browser-link.js`) that takes one connection per link the wallet asked for and connects it to that address and no other. The relay reads the greeting as it passes, so the leak check can show what the links look like.
- `network.json`: `"browserTls": "prefer"` (the default: Node's TLS if the page cannot be had, and the app says so), `"require"` (no disguised link without it) or `"off"`.
- The command-line wallet and nodes have no browser engine: their disguised links still use Node's TLS. Use the desktop app where it matters that the links look like a browser's.
- **Electron 39 → 45** (Chromium 142 → 156). Electron 39 no longer gets security fixes, and a greeting from a year-old Chrome is its own kind of mark. Electron 45 needs macOS 13 or later and is 64-bit only.
- **The app's own crypto stays the JavaScript one.** Electron's Node is built on BoringSSL, not OpenSSL. Up to Electron 39 it had no ML-DSA and the app used the JavaScript implementation (noble) without being asked. Electron 45's has ML-DSA and ML-KEM, so the app would have picked it as "native", and then failed on the first hash: BoringSSL has no SHA-3. The first run of the app's self-test inside Electron found that before any installer was built. `nativeFits` in `src/core/crypto.js` now says what "native" means (Node's own OpenSSL, with SHA-3), and the build machines check that the app is on the JavaScript implementation inside Electron.

**A firewall next to the tunnel (Linux).** Until now the VPN was routes and nothing else. Routes decide where a packet goes, not whether it may leave:

- the kill switch could only block *between* tunnels (the interface with its routes stayed, without a peer). From turning the VPN on until the first tunnel, nothing was blocked;
- where `resolvconf` is not installed (a stock Ubuntu desktop), the system kept asking its old DNS server. On a home network that is the router, which is outside the tunnel: every name looked up went to it and on to the internet provider;
- a narrower route beats the tunnel's. A network can hand one out with its DHCP answer ("TunnelVision", CVE-2024-3661) and take any range it likes around the tunnel; or call public addresses its "local network" (the LocalNet attack of "TunnelCrack");
- an Umbra node's address was left out of the tunnel as a whole: every port of it. A wallet made to believe that a website's address is a node's (by a forged DNS answer, the ServerIP attack of "TunnelCrack") would have sent that website's traffic around the tunnel.

The helper now keeps one nftables table, `inet umbra_guard`, next to the tunnel (`scripts/vpn-helper.js`). While it is loaded a packet may leave the computer only

- on the loopback, or into the tunnel (IPv4: the tunnel carries no IPv6, and IPv6 is refused at once instead of timing out inside it);
- to an Umbra node this wallet is linked to, **by address and port** (the app keeps the list: its links, and the one it is about to open, `src/vpn/outside.js`);
- to private addresses of the local network (10/8, 172.16/12, 192.168/16, link-local, local multicast), but never DNS;
- as DHCP, or what IPv6 needs to keep its addresses on the link.

Everything else is refused, whatever the routes say. DNS asked of any other server is sent to the tunnel's DNS server, inside the tunnel; DNS over TLS to the local network is refused. The decision is made twice: where packets are created, so that what is refused fails at once, and again after routing, on the interface a packet really leaves by.

Coming in, one thing is dropped: what is addressed to this computer's address inside the tunnel and arrives from anywhere but the tunnel. That is how someone on the local network feels for a tunnel from outside, to learn its address and what is open in it (CVE-2019-14899). `wg-quick` sets the same rule itself when it is given a default route, which Umbra's routes are not.

- **The kill switch is that table from the moment you turn it on**: before the first tunnel, between tunnels, and until the VPN is turned off. If the helper is restarted it keeps a kill switch that was on; a reboot always clears it; and the app clears what an earlier run of itself left behind (a crash with the VPN on) when it starts.
- **Run the helper installer again** (`deploy/vpn/install-helper-linux.sh`; in the app: "Update VPN helper") and install `nftables` if `nft` is missing (`sudo apt install nftables`). The old helper keeps working with the new app, on routes alone as before, and the app says which it has. `network.json` `"vpnFirewall": false` leaves the firewall out.
- Without the kill switch the firewall comes and goes with each tunnel, so between tunnels traffic goes out directly, as before.
- If another tool clears every firewall rule on the system (`nft flush ruleset`, which a reload of `nftables.service` does), this table goes with them. The helper looks each time the app asks how things stand (at every tunnel, and when you check for leaks), puts the table back, and the leak check says that it happened.
- **Not over SSH from another network.** A kill switch that blocks everything but the tunnel blocks the answers of a remote session too, from the first moment, and they go into the tunnel once one is up. `wallet.js vpn on --kill-switch` refuses to start in such a session (`--force` if it comes in another way); without the kill switch it warns. The wallet now also turns the VPN off when its terminal goes away or it is told to end (SIGHUP, SIGTERM), not only on Ctrl+C.
- macOS: unchanged in this release, routes only (the kill switch blocks between tunnels, DNS is set by `wg-quick`). Windows has no system VPN, as before.
- What it does not do: stop traffic to an Umbra node's own address *and* port (that is Umbra's link, which stays outside by design), or block anything after a reboot before the app has turned the VPN on.

**A leak check.** Mesh > System-wide VPN > "Check for leaks", or `wallet.js vpn check` (also from a second terminal while `vpn on` runs; `vpn on --check` looks once after the first tunnel). It says whether a tunnel is up, whether the firewall is loaded and if not why, which DNS servers the computer asks and whether a question to them goes into the tunnel, whether a public IPv6 address can be reached (with a tunnel up, that went around it), which address websites see, and whether the disguised links look like a browser's. Two of those send something: one connection attempt to a public IPv6 address and one HTTPS request to `https://1.1.1.1/cdn-cgi/trace`, the same party that answers the tunnel's DNS (`network.json`: `"leakCheckIpv6": false`, `"leakCheckUrl": false` or another address that answers with `ip=…` lines). Run it once with the VPN off and once with it on: it then compares the two addresses.

**A backup of the wallet in one file.** `src/core/backup.js`: the sealed keystore, `wallet-meta.json` (receive addresses, labels, contacts), and for a webhost or an exchange the receipts not yet claimed and the list of requests already paid. Nothing is unsealed to make it and nothing new is sealed: the file is as private as the wallet's folder and opens with the same passphrase. It is written in full or not at all, readable by its owner only, and read back and checked before it counts as saved.

- App: Security > Backup ("Save a backup…" asks for the passphrase and tries it on the copy first; "Check a backup…"; "Restore from a backup…", also on the first screen). Restoring keeps the wallet that was in use, in `wallets/<its address>/`.
- Command line: `wallet.js backup [file or folder]`, `backup-check <file>`, `backup-restore <file> [--replace]`.
- Wallet RPC: `backupwallet [label]` writes into `<data>/backups` (or `--rpc-backup-dir`), under a name it makes itself and never over another file: a caller chooses a label, not a path. See WALLET-RPC.md.
- A backup holds no coins and no history: any node gives those back. An old backup restores the whole balance. It is worth nothing without the passphrase (or the 24 words), to a thief and to you.

**Also fixed**

- Quitting the app, or switching wallets, with the VPN on now waits for the helper to take the tunnel down (four seconds at most). Before, the app could be gone before the request, and the tunnel stayed up with nothing behind it: no internet until the VPN was turned on and off again.
- The helper installer restarts a helper that is running. An update used to leave the old one running until the next reboot.
- A disguised link whose other side had closed its half of the connection stayed open until the next write (`src/p2p/ws.js`).

**Checked by** `scripts/linktest.js` (a whole Umbra link through a real Chrome, and the greeting it sends), `scripts/guardtest.js` (the helper's rules with real packets between network namespaces: the home router's DNS, routes pushed around the tunnel, a container's traffic, IPv6; needs root), `scripts/vpntest.js` (the helper, the app's side, the leak check), `scripts/featuretest.js` and `scripts/rpctest.js` (backups), and in Electron itself on the build machines (`scripts/electron-smoke.js`, and the app started once with `UMBRA_SMOKE=1`).

### Payments that wait for a secret: hash locks (1.5.0)

- **A new network upgrade, "hash-locks"** (`src/core/htlc.js`). A payment can be set aside for one recipient under the SHA-256 hash of a 32-byte secret and a block height. Before that height, whoever shows the secret releases it to the recipient; from that height on, it goes back to the sender. Nothing else can move it. Two chains that both have this can trade UMB for their coins with no one in between (an atomic swap): the same hash locks a payment on each, and claiming one shows the secret that claims the other.
- Three new transactions: `htlc_lock`, `htlc_claim`, `htlc_refund`. A lock is open for 2 to 1,296,000 blocks (60 days at 4 s). A recipient with an empty wallet can still claim: the fee comes out of what the claim pays.
- In the wallet RPC (`--wallet-rpc`): `htlclock`, `htlcclaim`, `htlcrefund`, `gethtlc`, `findhtlcs`, `listhtlcs`, and `hash_locks` / `block_seconds` in `getblockchaininfo`. See WALLET-RPC.md.
- **Off until the validators vote it in.** It is experimental: a validator votes for it only when its operator adds `--signal hash-locks`, and it switches on like any upgrade (80% of a 1,000-block window, then 21,600 blocks' notice). Until then every hash-lock transaction is refused, and 1.5.0 behaves like 1.4.9 on the network.
- Validators that will vote for it should all be on 1.5.0 first: an older node can't apply these transactions once the upgrade is on.

### Traffic between countries without a database on every node (1.4.9)

The website's map draws arcs from what validators and webhosts report about their peers. Until now a node could only name a peer's country if it had the country database itself (`--geoip`), so with the database on the API node alone every arc was "unplaced" and the map showed none.

- Reports are now version 3: bytes to a peer whose country the node doesn't know are listed by that peer's node ID, when the peer is a staked validator or a webhost. The API node, which has the database, places both ends. Only the API node needs `--geoip`.
- Operators already report themselves, so this names no one new. A customer's wallet app is never named: its bytes count as unplaced, as before. Links through an Apache entrance are placed now too, since the peer is named rather than placed by its address.
- Update the API node and the validators and webhosts; arcs appear as each one does. Nodes on 1.4.8 and older still report (version 2) and still count, but they don't pass version 3 reports on, so update the nodes between your reporters and the API node first.

### Room for wallets on the same server, and open nodes with the API (1.4.8)

- **A connection from the node's own server is always let in.** A node with its 24 peers used to turn away every new connection, the wallet tool on the same server included, so staking from the server timed out ("connecting to any node", or "verifying the chain" when the wallet ended up on nodes that were behind). Links through the disguised entrance (`--ws-path`) all come from Apache on 127.0.0.1, so they don't count as local.
- **A node that serves the API (`--api-port`) lets in every node that connects to it**, not only 24. `--no-open-peers` keeps such a node to 24 (for an API that is only there for the server's own tools). It still dials out to no more than 24 itself. What stays limited is how many connections are in the middle of their handshake at once (64), so that a flood of half-open connections can't tie up the node.
- **A webhost's service in the metrics** (`--metrics-port`): `umbra_tunnels_hosting` (customer tunnels open now), `umbra_tunnels_hosted_total`, `umbra_tunnel_hosted_bytes_total` (both ways), `umbra_receipts_received_total` and `umbra_vpn_sessions_total`. Webhost pay comes from chance tunnels as well as the VPN, and until now nothing outside the node could see them.
- A node without the API keeps to 24 peers as before (twice that while handshakes are under way).

### A wallet RPC for exchanges, and plain nodes (1.4.7)

- **`--wallet-rpc <port>`** serves a Bitcoin-style JSON-RPC wallet from a full node, on 127.0.0.1 with a password (`--rpc-password-file`, 16+ characters): a deposit address per customer (`getnewaddress`, from the recovery phrase), balances, every deposit with its txid, block and confirmations (`listtransactions`, `listsinceblock`, `gettransaction`), and withdrawals (`sendtoaddress`, `sendmany`) that are paid once per `request_id`, also across a crash. Deposits are moved to the main account by themselves (one 0.001 UMB fee each; `--no-sweep` to leave them). `--watch-only <file>` follows a list of addresses without keys. Everything is in **WALLET-RPC.md**, and `scripts/rpctest.js` tests it.
- **`--plain`** runs a node with blocks and transactions only: no cover traffic, no chance contacts or tunnels to webhosts (so it signs no service receipts), no chaff or VPN, and it doesn't prove to peers which wallet runs it, which would tie that wallet to the server's address. For exchanges and payment services; not for validators or webhosts. It refuses `--cover`, `--vpn-server` and `--ws-path`.
- A wallet can now have 100,000 receive addresses (was 10,000).
- `deploy/mainnet/network.mainnet.json` lists the six umbraproject.net seeds (it had placeholders).

### Blocks take about a third of the disk (1.4.6)

- **Block records in format 2** (`src/storage/blockcodec.js`): the validators' signatures are stored as bytes instead of hex text, and each block's `lastCommit` stores only what the previous block's commit doesn't already hold. With six validators an empty block went from about 91 KB to about 28 KB on disk: at one block every 4 seconds, about 0.6 GB a day instead of 2 GB. Blocks read back exactly as before; peers are still sent the older form, which every version reads.
- **Older blocks:** stop the node and run `node tools/compact-blocks.js <data folder>` once to rewrite the blocks stored before 1.4.6 the same way (about two thirds smaller). Safe to stop half way.
- **Going back to a release before 1.4.6:** stop the node and run `node tools/blocks-to-format1.js <data folder>` first; older releases read only the older form. (The upgrade test does exactly this before it opens the folder with 0.6.2.)
- **A daily bandwidth limit for servers:** `--daily-limit <GB>` counts what the node sends and receives each UTC day (peer links and tunnels, plus its decoy visits). From 85% its cover traffic and chaff stop; at 100% it refuses new customer tunnels, answering "busy" so the customer's app tries another webhost at once. Blocks, votes and transactions are never held back, so a validator over its limit keeps signing and is never jailed for it; on a busy chain that traffic can take it a little over. The count is kept in `bandwidth.json` in the data folder, resets at midnight UTC, and shows in the minute status line (`bandwidth 12.3/50 GB today`). The system-wide WireGuard VPN's own traffic is not counted, but no new VPN sessions start once the limit is reached.
- **Much less traffic while the network can't make blocks.** A validator re-sent its latest votes every 2 seconds for as long as a height went undecided, each tagged so every node passed it on, with a 3.3 KB signature each: during the umbra-5 stop that kept bandwidth at its usual rate for nothing. Re-sends now wait twice as long each time, up to 30 seconds, and start again quickly at each new round or block (in a 7-validator stall: 29 messages a minute per validator down to 4, then 2). Cover traffic does go on during a stall, on purpose: traffic that stopped whenever the chain did would tell an observer something.
- Separately, the system journal: the node logs cover traffic every few seconds. `journalctl --disk-usage` shows what it takes; `SystemMaxUse=500M` in `/etc/systemd/journald.conf` caps it.

### Countries on the map from addresses (1.4.5)

- **`--geoip <file>`** gives a node an offline IP-to-country database: DB-IP's free "IP to Country Lite" (https://db-ip.com/db/download/ip-to-country-lite, the `.csv.gz` as downloaded; CC BY 4.0, a new one each month). The node serving the API then places on the map every node that set no `--region`, by the address of its link to that node, and fills in the countries of its own peers' links. Nothing is looked up online, and only two-letter country codes are published, never an address.
- `deploy/apache/setup-apache-api.sh` no longer adds its own `Access-Control-Allow-Origin`: the node sends one, and two made browsers refuse every answer (the website's explorer stayed "Offline").

### Network recovery for umbra-5 (1.4.4): every validator must update

- **umbra-5 stopped after block 59587.** Downtime jailing had taken 4 of the 7 bootstrap validators out of the validator set at once (they were signing, but their precommits arrived after the commit was cut: the 1.4.3 fix), and the validators left couldn't make 2/3 between them. No block, so no unjail transaction could get in either.
- **1.4.4 makes block 59588 with everyone back.** For that one block of that one chain (`src/core/recovery.js`), the validators are counted with nobody jailed and the proposer turns start over the whole set; the block itself clears every jail. Penalties already taken stay taken; no balance or past block changes.
- **From then on, one window's jailing can't take a third of the signing stake out at once.** That many missing together is a network problem, and jailing them all is what stopped the chain.
- **Every validator must run 1.4.4** (with its own key) before block 59588 can be made: more than 2/3 of the stake of all validators, jailed ones included. Wallets and other nodes need it to follow past 59587; light wallets accept that block only from validator keys they already know (from the genesis or their trusted set).

### Distant validators no longer counted as down (1.4.3)

- **A validator far from the large ones was counted as missing every block while signing every one.** A block's commit was cut the moment 2/3 of the stake had signed, and precommits that came in after that were dropped. With the bootstrap validators close together holding most of the stake, a small validator a few hundred milliseconds away was never in the next block's `lastCommit`, which is what downtime is counted from, so it was jailed (and lost 0.10% of its stake) at the end of every 100-block window.
- Now a node keeps the precommits for its newest block that arrive after the commit is cut (each one checked), and the next block's `lastCommit` lists them. It matters on the validators that propose: **update the bootstrap validators first**. No vote is needed; 1.4.3 nodes work with older ones.

### Choosing a wallet file in the app (1.4.2)

- **Security > Wallet file** (and "Use a wallet file…" on the first screen) opens a file chooser for a keystore (`founder.keystore.json`). Umbra checks the file first: a `public.json`, a file that isn't a keystore, or a key whose address doesn't match is refused and nothing changes.
- The wallet in use is kept, with its receive addresses, contacts and private notes, in `wallets/<address>/` in the app's folder, and listed under "Wallets used here before" to switch back to. The chosen file is copied in (readable by you only; the original stays where it was), and Umbra restarts to ask for that wallet's passphrase. Nothing is deleted.

### Less traffic between nodes, smaller API answers (1.4.1)

- **Finished blocks are no longer passed around again and again.** Every validator announces each block it commits, each with its own set of signatures, so the copies never matched and each validator received about 13 of them, with an ID for every transaction in each. That was about a fifth of a validator's traffic at full load. Now a node doesn't pass on a block it already has, and doesn't send one to the validators that signed it. In a 4-validator load test, what each validator received per transfer fell from about 4,700 to about 4,000 bytes.
- **The public API gzips its answers** for browsers and other clients that accept it, compressing each answer once per block rather than once per visitor.
- Nothing about blocks or rules changed: 1.4.1 nodes work with older ones, and a network gains more as more nodes run it.

### Webhosts from 2,000 UMB (1.4.0)

- **Another network rule, `webhost-stake-2k` (bit 14), lowers the webhost stake to 2,000 UMB**, the same as a validator's. It is voted in the same way as `webhost-stake-10k`; validators running 1.4.0 signal both, and the lower limit counts as soon as `webhost-stake-2k` is on, whether or not the 10,000 rule is.
- It is a new rule rather than a change to bit 13, because validators running 1.3.0 already signal bit 13 meaning 10,000: two meanings for one bit would split the chain when it switched on.

### Webhosts from 10,000 UMB (1.3.0)

- **A new network rule, `webhost-stake-10k` (bit 13), lowers the webhost stake from 100,000 UMB to 10,000 UMB.** On a running network such as `umbra-5` it is voted in like every rule: once validators running 1.3.0 make up 80% of a 1,000-block window, it switches on about a day later. A genesis made with 1.3.0 has it from block 1.
- It counts both when a webhost registers and when it unstakes: a webhost whose stake falls below the limit stops being a webhost. Webhosts already registered stay registered.
- The app's Webhost card and `minWebhostStake` in `/api/status` show the limit the network uses now.

### Validators from 2,000 UMB (1.2.0)

- **A genesis made with 1.2.0 sets the validator stake at 2,000 UMB**, down from 100,000, and **the 100 largest stakes sign blocks.** Both are genesis settings (`minValidatorStakeUmb` and `maxValidators` in the ceremony's `params`); a network made before 1.2.0 names neither and keeps 100,000 UMB with no limit, so running networks don't split.
- **Why a limit.** At 100,000 UMB the supply allowed at most 10,000 validators; at 2,000 it allows 500,000. Every validator votes twice a round and adds a 3.3 KB signature to every commit, so one holder could slow the network by splitting coins into hundreds of validators. With the limit, staking more than the 100th largest stake is what it takes to sign blocks; equal stakes go to the lower address.
- **Webhosts still stake 100,000 UMB.** A light wallet used to find webhosts among the validators; with a limit a webhost may not be one, so nodes now also name the registered webhosts, and the wallet checks each against the state root as before.
- `verify-genesis --mainnet` refuses a validator stake under 100,000 UMB with no limit, and a genesis that makes the founder a validator.

Also in 1.2.0, from a review of the code:
- `make-genesis` says which key file is missing and how to make it, refuses a keystore where a `public.json` belongs, and writes the unstaking wait in days.
- `scripts/node.js` says when a path starts with "/" by mistake, when it has no `--seeds` (a node never looks for others itself), and every minute while it has no peers.
- The Apache webhost script refreshes the package lists before installing certbot, opens ports 80 and 443 before asking Let's Encrypt for a certificate, and says what to check when that fails.
- The testnet starter finds stored chains in the current folder layout, and folders whose names have spaces.
- **The public API:** a node whose API port was taken used to stop altogether; now it logs "The public API could not start …" and runs without it. Behind Apache or Caddy every visitor seemed to come from 127.0.0.1 and shared one limit of 240 requests a minute, so a few open pages were refused; each visitor now has its own limit. And `deploy/apache/setup-apache-api.sh` serves the API over HTTPS on a server that runs Apache, where the Caddy example could not work.
- A dropped connection now says why ("socket error: ECONNRESET", "ETIMEDOUT" …).

### Faster private payments (1.1.0)

Checking a private payment's proof is the work that limits how many fit a block, and 61% of that work was rebuilding the proof's hash trees and stretching each of their 4,080 seeds into an 8.8 KB string. FAEST, the signature scheme Umbra's proof follows, has since changed exactly that part (its version 3 specification, 2025). 1.1.0 adds those changes as a second form of the proof:

- **17 trees, one of 256 leaves and 16 of 128, and 8 bits of the challenge paid for in work** by the prover (256 hashes on average). A checker stretches 2,287 seeds instead of 4,080. Soundness stays where it was: a forgery still takes about 2^124 hash evaluations.
- **AES-128 in counter mode** stretches seeds whose strings are 4 KB or longer (every payment that spends notes), as in FAEST: three times as fast as SHAKE on processors with AES instructions. Shorter strings stay on SHAKE, which is faster there.
- **Proofs are 6% larger** (one more tree); the rules proved, the fees and everything else about a payment are the same.

Checking a proof, by notes the payment can spend (one thread, median, `node tools/zk-bench.js`):

| Notes | 0 | 1 | 2 | 4 | 8 |
|---|---|---|---|---|---|
| First form | 30 ms | 65 ms | 105 ms | 197 ms | 357 ms |
| Second form | 24 ms (76%) | 42 ms (66%) | 60 ms (57%) | 105 ms (53%) | 169 ms (47%) |
| Proof, second form | 43,864 bytes | 97,992 | 151,848 | 259,832 | 475,800 |

A payment's share of a block's room follows that cost, so the same room holds more. On a test network of one validator on this 2-core machine (`node tools/loadtest-private.js --places <n> --form 1|2`):

| | First form | Second form |
|---|---|---|
| Two notes | 7.9 a second | **13.0** |
| One note | 12.7 | **18.1** |
| Coins moved in | 20.2 | **38.8** |
| Up to eight notes | 2.2 | **4.0** |

How it reaches a network:
- **Rule `faster-proofs` (bit 12).** On from the first block in a genesis made with 1.1.0. A running network switches it on by the usual vote: a day after validators with 80% of the stake run 1.1.0. Until then wallets make first-form proofs and nodes refuse the second form.
- **First-form proofs stay valid for good**, at the room they always took, so payments made by older wallets still go in.
- **The test network the app makes for itself** is started afresh the first time 1.1.0 runs, with the rule on (your wallet stays).
- Also in this release: a validator now lets proofs wait for its checking threads by the work they add up to (three blocks' room), not by their number. Counted by number, a burst of small payments filled the queue and some were dropped: 85 of 480 in a test, now none.

### Light wallets after an absence (1.0.0)

A validator that has unstaked and waited out the 21 days risks nothing by signing a second chain. A light wallet that was away for longer than that would have believed it. From 1.0.0 a light wallet trusts the validators it knows for two thirds of the unstaking wait, counted from the newest block it checked: 14 days with the 21-day wait. Past that it takes no header and asks for a checkpoint, the height and hash of a recent block, from a source the user trusts:

- **Where to get one:** any node prints `light wallets can start here with --checkpoint 184000:9f2c…` to its log; `--checkpoint-file <f>` keeps a JSON file current for a website (`{chainId, height, hash, checkpoint, time}`); another wallet on the same network shows its own.
- **In the app:** a box at the top of the side panel says how long the wallet has been away and takes the text. **CLI wallet:** `--checkpoint 184000:9f2c…`; without it the wallet says what it needs and stops.
- The wallet asks its nodes for that block and its validators, and uses it only if the block hashes to what the user gave, the validators hash to the header's list, and the block is within the window of now. A node that has no such block is not cut off: the user's text may be the wrong one, and the wallet says so.
- **Full nodes:** a node catching up from the genesis checks every commit with the keys of the validators of the time, which may have left long ago. Start seeds and validators with `--trust height:hash` (a block from a node you run) or `--state-sync`. A node with `--trust` takes no other block at that height, and will not open a stored chain that has one.

The window follows the wait set in the genesis. See MAINNET.md.

### Bug review for 1.0.0

- **Costly requests are rationed per peer.** Blocks, headers, proofs, checkpoints and private-payment records are answered at most 50 a second (100 at once) to one peer, and not while 16 MB is already queued to it; past that the peer is told the node is busy.
- **Random choices come from the system's secure source.** Cover traffic, decoy timing, peer and relay choice, and the wallet's sampling used `Math.random()`, whose output can be predicted from a few values seen. All of it now uses `crypto.randomBytes`.
- **Amounts are parsed strictly.** "1,5", "1e3", "0x10", negative numbers and more than 6 decimals are refused instead of read as something else.
- **Files that must not be half-written aren't.** Keystores and node keys are written to a temporary file, flushed to disk and renamed; a new keystore never replaces an existing one; a damaged node key is replaced with a new identity and logged, instead of stopping the node.
- **The app escapes everything from the network** that it shows (peer ports, block hashes, fees and the rest), and the website's traffic map does the same.
- **A validator keeps at most 16 proposals for rounds ahead** of its own; proposals are sent again, so nothing is lost.

### Light wallets catch up in one step (0.6.2)

A light wallet checks block headers by their commits, and a header carries two commits: about 13 KB per validator, so 62 KB a block with four validators. A wallet that had been closed for a day read 21,600 of them, 1.4 GB, before it could show a balance. It now asks for the newest block, the header before it and its validators (109 KB with four validators) and accepts that block when validators it already trusts, holding more than 2/3 of the stake it trusts them with, signed it. That gives the same result as reading every header and rests on the same assumption. If more than a third of that stake has left the validator set since the wallet last looked, it reads the headers one by one as before. Nodes older than 0.6.2 don't answer the request, and wallets fall back the same way: update the nodes that customers connect to (the webhosts).

### The VPN never carries what names your wallet (0.6.2)

The system-wide VPN sends a computer's traffic out through a webhost. Umbra's own traffic must not go that way. A node's links name the wallet that runs it (the first message on every link says so), and a payment that isn't private names its sender to everyone: either of them coming out of a webhost would tell whoever sees it there which wallet is using that webhost at that moment, and tie everything else leaving the same webhost to that wallet. The VPN's cover would be gone, and Umbra's own software would have given it away.

Earlier versions kept the links that existed when a tunnel opened outside it. A node dialled while the tunnel was up went through it, and so did the links of a node with more peers than the tunnel had room to leave outside. From 0.6.2:

- **A link says nothing before it has been asked about.** Once it is connected, and before the first message, the address it is really connected to is checked against the tunnel's routes. If it would run through the tunnel it is closed without a word.
- **A node is dialled only after its address has been routed around the tunnel**, and the link then goes to exactly that address (a name can have several). With no room for another address (twelve fit), or while the kill switch waits for its next tunnel, it is not dialled.
- **Before a tunnel's routes are set, links to addresses they will not leave outside are closed.** While routes change, and after a change that failed, only what is outside both before and after counts as outside.
- **A payment that shows your address goes out only on links outside the tunnel**, whatever the rules above did. If there is none, it is not sent and the wallet says why. That covers every payment that isn't private, and a private one that moves coins in from your public balance.
- **Only tunnels that ride inside the link to the webhost are used for the VPN** (every current webhost offers that). A tunnel straight to a webhost's WireGuard port would have taken Umbra's links with it, and shown as WireGuard to your internet provider.

Addresses on the networks the computer is attached to directly (your home network, the computer itself) never enter a tunnel and need no route of their own. The helper now changes the routes of a running tunnel in place, so leaving one more address outside no longer makes the tunnel reconnect: **run the helper installer again** (`deploy/vpn/install-helper-linux.sh` or `install-helper-macos.sh`) to get that; the old helper still works with the new app.

What this does not do: hide your wallet from the nodes it is linked to (they see its address either way), or send private payments through the VPN. Private payments leave on the same direct links as everything else. A validator, or any node that should serve many peers, should not turn the system-wide VPN on: with a tunnel up it keeps links to at most twelve addresses.

### Security fixes in 0.6.2

Found while reading the code for the changes above:

- **A payment's totals were compared only in the bits both had** (private payments, found while adding the two small sizes, and never in a released version). In the sizes that spend one note or none, the outputs' total has one bit more than the inputs'; left unchecked, that bit would have let a payment make 2^53 micro-UMB from nothing, up to what the private pool holds. Every bit of both totals is now in a rule, and the tests build that very forgery to show which rule stops it.
- **A private payment sent right after another from the same account could be lost.** A node that receives a payment before its sender's earlier one waits for the earlier one. It only waited when the earlier one was being checked at that moment; if the earlier one was itself waiting, the later one was dropped, and nobody sent it again. Three payments in quick succession from one wallet were enough, and coins moved in are now made fast enough (0.08 s) to do that every time. A node now holds such a payment until its turn and takes it the moment the one before it is in; a wallet's node offers its own waiting payments to its peers again every second block; and a node that is offered a payment it holds but never took in looks at it again. No rule change: update the nodes.

- **A validator could propose every block** (see `proposer-rotation` above). Fixed by the rule change; a network is protected once the feature is on.
- **Anyone could hang extra data on someone else's payment** (see `strict-blocks` above). A node that took such a copy carried megabytes for the price of a 0.001 UMB payment, and two nodes holding different copies measured the same block at different sizes. Nodes now refuse those copies outright; the rule change closes the same door for proposers.
- **A broken copy of a pending payment could stand in for the real one.** A transaction's ID doesn't cover its signature, and a node kept whatever a peer sent under its ID before checking it. A peer that got hold of a pending payment could send copies with a broken signature ahead of it; a node that took one no longer fetched the real payment and refused every proposal that included it, then had to catch up block by block, which for a validator means missed votes. A node now forgets a copy as soon as its signature fails, and checks any copy it has not checked yet before using it to rebuild a block, fetching the real one from the block's sender if the copy is bad. This needs no rule change: update the nodes.

### Security fixes in 0.5.0

Found in a full review of the code. Update and, where noted, act:

- **Webhost VPN clients reach the internet only.** Before, a client could reach other clients, the webhost's own services and its private networks through the tunnel, including a cloud server's metadata service (which can hand out credentials). Webhosts: restart the node so the VPN server applies the new firewall rules.
- **The root VPN helper runs one command at a time.** Before, a "down" arriving while an "up" was still running could leave the interface, routes and kill switch mixed. Users of the system-wide VPN: run the helper installer again (`deploy/vpn/install-helper-linux.sh` or `install-helper-macos.sh`), because the helper is a root-owned copy.
- **AES-GCM accepts only full 16-byte tags.** Before, a box with a tag cut down to 4 bytes was checked as given.
- **Denial-of-service limits.** These limits are new:
  - one peer can start at most 60,000 transaction requests;
  - compact proposals and blocks are rebuilt only after their proposer's signature or commit checks out, with at most 32 rebuilds waiting;
  - one peer can hold at most two of a webhost's tunnels;
  - a new account's key is remembered for its next transactions only if it really is that account's;
  - light wallets fetch the network-wide unbonding list and pay ledger once a minute instead of on every poll, and full nodes answer each proof key once per request.
- **Disguised links carry every frame size the protocol uses.** They accepted messages only up to 20 MB, below the 24 MB block replies to wallets.

Wallets and apps work with either version, except that an ML-DSA-44 wallet needs 0.5.0 validators. Upgrade all validators before load rises, anyone sends a batch payment or anyone creates an ML-DSA-44 wallet.

### Network upgrades without a flag day

From 0.6.0 on, new rules don't need everyone to update at an agreed moment:

1. A release that knows an upgrade has its validators **signal** for it in every block they propose. Older releases ignore the field and keep following the chain.
2. Blocks are counted in windows of 1,000 (`params.upgradeWindow`). When at least 80% of a window's blocks signal (`params.upgradeThreshold`, 67 to 100), the upgrade **locks in**. Validators take turns proposing in proportion to stake (with `proposer-rotation` on, exactly), so that is 80% of active stake.
3. It **activates** 21,600 blocks (about a day, `params.upgradeDelay`) later. That day is for webhosts, explorers and other nodes to update.

Before activation nothing changes in the state root, so 0.5.0 nodes keep agreeing on every block. At activation they stop with a state-root mismatch rather than follow different rules.

- **See where each upgrade stands:** the node log (`upgrades` line every minute), the app (Security > Network upgrades), `node scripts/wallet.js upgrades`, or `umbra_upgrade_state` in the metrics.
- **Decline an upgrade:** start the validator with `--no-signal shared-accounts` (or several names, or `all`). With more than 20% of stake declining, an upgrade never locks in.
- **Experimental upgrades are the other way round:** a validator votes for one only when started with `--signal <name>` (today: `shielded`, private payments, which votes for `private-limit` first; and `hash-locks`).
- **When a newer release's upgrade locks in,** older 0.6.x nodes log `UPDATE NEEDED` with the activation height.

The network rules, then, are: every validator runs 0.6.0 or later; operators who agree keep the default; and the upgrade takes effect a day after 80% of stake signals.

### Shared accounts (founder and treasury funds)

A shared account pays out only when enough of its members approve. No key can sign for it: its address comes from the transaction that made it. Each member approves from their own wallet with an ordinary signed transaction, so nothing new has to be trusted.

For the founder's 100,000,000 UMB, a sensible setup is 2 of 3 members:
- the founder wallet;
- a second wallet on a different computer;
- a third wallet whose recovery phrase is kept offline, for example with a lawyer.

Then move most of the founder balance into the shared account. One stolen or lost key can't move it.

```bash
node scripts/wallet.js shared-create --members umb1aaa…,umb1bbb…,umb1ccc… --need 2 --amount 90000000
node scripts/wallet.js shared-propose <account> <recipient> 250000     # counts as your approval
node scripts/wallet.js shared <account>                                # other members see it…
node scripts/wallet.js shared-approve <account> 1                      # …and approve; it runs at 2 of 3
```

Changing the members works the same way (`shared-members <account> --members … --need …`), and it clears every open proposal. A proposal expires after 7 days. Each member can have at most 4 open. Vesting still applies: only the unlocked part of the founder balance can move in. The app has the same under Wallet > Shared accounts.

### Recovery phrase and receiving privately

- **Recovery phrase.** Every wallet whose key is stored as a seed (all made since 0.4) has a 24-word recovery phrase: Security > Recovery phrase in the app, or `wallet.js phrase`. It uses the standard BIP-39 word list. `restore` (or "Restore a wallet" on the app's first screen) makes the same wallet again with a new passphrase. `addresses --find` then finds the receive addresses that were used. The words also say which kind of signatures the wallet uses, except for one phrase in 256, which fits both kinds: the app and `restore` then show the two addresses the words can stand for, and you pick yours. A wallet with such a phrase says so when it shows the words, so you can note the kind beside them. The founder key from `keygen.js` has a phrase too: write it down and keep it offline.
- **Receive addresses.** `wallet.js receive` (Wallet > Receive privately in the app) makes a new address for each payer, with a payment request (`umbra:umb1…?amount=…&key=…`) and a QR code. Payers can't see each other's payments or the rest of the wallet.
- **Private notes.** The request carries a note key, and `wallet.js pay <request> --note "…"` encrypts a note only the recipient can read (ML-KEM-768 + AES-256-GCM, always the same size). This needs the `memos` upgrade.
- **What is still public:** amounts, the sending address and the receiving address. Moving coins from a receive address to the main account (`sweep`) links the two in public.
- **Address book:** `contact-add`, `contacts`, or Wallet > Contacts in the app. Labels and contacts are stored encrypted with a key derived from the recovery phrase.

### Light wallets and missing accounts

Nodes now prove that an account or record doesn't exist. They send its bucket of the state tree and that bucket's path to the root. A light wallet talking to such a node no longer believes a bare "doesn't exist", so a hostile node can't make a balance look like zero. Older nodes still answer the old way, and the wallet accepts that from them as before.

### Private payments (experimental)

A payment can hide its sender, recipient and amount. Coins move into "notes"; spending a note carries a zero-knowledge proof built from SHA-3 only (no elliptic curves, no lattices, no trusted setup). `PRIVACY-DESIGN.md` has the research behind the choice, the algorithm, the measurements and the limits.

- **It is off until the network switches it on.** From 1.15.1 validators vote for it by default (below). The proof system follows published constructions, but this implementation has had no outside audit.
  - A new network: add `"shielded"` to `params.features` in the ceremony file (`make-genesis.js` prints which upgrades are on from block 0), and set `params.maxShieldedPerBlock` if the default room of 32 a block doesn't suit its validators ("Throughput" above says how to choose).
  - A running network: from 1.15.1 every validator votes for it by default, after the ceiling on the private pool and the expiry, and then for twice the room (`private-room`); `--no-signal private-limit,private-expiry,shielded,private-room` leaves them out. It then locks in and activates like any upgrade (next section). On 1.12.0 to 1.15.0 a validator votes for it only when started with `--signal shielded` (PRIVATE-VOTE.md).
  - The local devnet has it on, so you can try it in the app (Wallet > Private payments).
- **Who can use it.** Every kind of wallet: the app as a full node, the app as a light wallet, and the command-line wallet (`wallet.js private`, `shield`, `send-private`, `unshield`, `combine`). A light wallet reads the records of private payments from nodes and checks each against the state the validators signed, so a node can keep it waiting but can't mislead it.
- **What it costs.** A payment that spends up to 2 notes is 150 KB on the wire (its proof is 143 KB), takes a wallet 0.3 s to make and a validator 0.08 s to check, on a worker thread; the fee is at least 0.1 UMB and a block has room for 32, beside its ordinary payments. Up to 4 notes: 251 KB, 0.175 UMB, 18 a block. Up to 8 notes: 455 KB, 0.325 UMB, 9 a block. A payment that one note covers: 99 KB, 0.0625 UMB, 51 a block. Coins moved in from a public balance: 48 KB, 0.025 UMB, 128 a block. A wallet picks the smallest that fits, and combines notes first when a payment needs more than eight. A node keeps three blocks' worth of private payments waiting, counted by the room they would take, and refuses more.
- **What a validator needs.** Proofs are checked on worker threads, half the cores by default (`--zk-threads`). With the default room, give validators 4 cores; "Throughput" has the measurements.
- **What a node stores and serves.** Beside its blocks, each full node keeps the records and encrypted notes of private payments in `db/notes.idx` and `db/notes.enc` (about 3 KB a payment), and sends them to light wallets on request, at most 32 MB per wallet every ten seconds. The files are rebuilt from the node's blocks if they are lost or damaged. A node that prunes block bodies, or started from a checkpoint, can't rebuild records older than its blocks; light wallets then ask another node. Keep at least one node that has every block (started from genesis, without `--prune-bodies`) so that wallets restored from their 24 words can find old private notes.
- **What stays safe if it fails.** The chain counts the coins held in notes and never lets that count go below zero, so a flaw in the proof system could cost the people using private payments their private coins, but could not create coins.
- **Metrics:** `umbra_private_notes`, `umbra_private_pool_umb`, `umbra_private_payments_waiting`, `umbra_private_payments_per_block_max`, `umbra_private_proofs_waiting`, `umbra_private_proofs_checked_total`, `umbra_private_proof_threads`. `/api/status` reports `privatePool` and `privateNotes`.
- **Not yet:** more than one recipient in a payment; a view-only key; a way to send a private payment without the first node learning which wallet it came from.

### State sync and pruning

- **Start a node from a checkpoint** instead of replaying from genesis. Get a checkpoint from a node you trust: `curl https://your-node/api/checkpoint`, or the `checkpoint` line in its log. Then:
  ```bash
  node scripts/node.js --data /var/lib/umbra --genesis genesis.json --seeds seed1.example.org:7447 --state-sync 184000:9f2c…
  ```
  The node fetches the state at that height and checks everything against the hash before using it: the state root, the validator sets, the commit and the supply. Then it follows the chain from there. Nodes keep the 3 newest checkpoints (every 1,000 blocks), so use a recent one. The state comes as two files, a part at a time (3 MB, about 20 MB a second from one peer), and is written to disk as it comes; it is checked where it lies and the two files become the node's first snapshot as they are, so its size is not limited by memory. A node takes at most 64 GB unless started with `--state-sync-max-gb <n>`. A node of a release before 1.0.0 asks for the state as one text: a 1.0.0 node makes one from the two files and sends it, as long as no rule that release does not know is in force and the text is not over 256 MB. A node of 1.0.0 can start from a 0.6.2 node only while the state is small (0.6.2 cannot make a text past 512 MB).
- **`--prune-bodies <n>`** (n at least 10,000) keeps only the headers of older blocks. That is a few KB per block instead of up to 2 MB. Light wallets and the explorer's block list still work. A pruned node can't serve old blocks, so keep one or two `--archive` nodes for anyone syncing from genesis.

### Measuring on real machines

1. Start each node with `--metrics-port 9464`. It serves Prometheus-format metrics on 127.0.0.1 only: height, transactions and payments committed, mempool, peers, link and cover bytes, relay counters, CPU, memory, store size, upgrade state, and for private payments how many wait, how many proofs wait for a worker thread and how many were checked. Read them with `curl http://127.0.0.1:9464/metrics` or Prometheus, over SSH if remote.
2. From a machine outside the validators, drive the testnet. Use a funded test wallet folder, never the founder key:
   ```bash
   node tools/loadtest.js --remote --genesis genesis.json --seeds v1:7447,v2:7447,v3:7447,v4:7447 \
     --api https://v1.example.org,https://v2.example.org --funder ./loadtest-wallet --rate 5000 --senders 400 --per 25
   ```
   It prints included transactions per second and bytes received per transaction per node. It refuses a chain id that looks like mainnet.
3. Watch `umbra_process_cpu_seconds_total` and `umbra_link_bytes` on each validator during the run. Then repeat with `--sig ml-dsa-44`, and with the validators in different regions.

### Signed installers and releases

- **Code signing:** store these as repository secrets (GitHub: Settings > Secrets and variables > Actions > New repository secret) and the installer workflow signs. Without them it builds unsigned installers, as before.
  - **macOS** (Apple Developer Program, 99 USD a year): `CSC_LINK` (your Developer ID Application certificate exported as a .p12, then base64: `base64 -i cert.p12 | pbcopy`), `CSC_KEY_PASSWORD` (the .p12's password), and for notarization `APPLE_ID`, `APPLE_APP_SPECIFIC_PASSWORD` (made at account.apple.com > Sign-In and Security > App-Specific Passwords), `APPLE_TEAM_ID`. With these the .dmg is signed and notarized, or the build fails; it is never half-signed.
  - **Windows, Azure Artifact Signing** (Microsoft's cloud signing, from 9.99 USD a month): `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` (an App registration with the "Artifact Signing Certificate Profile Signer" role on your certificate profile; the secret's value, not its ID), `AZURE_SIGN_ENDPOINT` (e.g. `https://eus.codesigning.azure.net/`), `AZURE_SIGN_ACCOUNT` (the signing account's name), `AZURE_SIGN_PROFILE` (the certificate profile's name), `AZURE_SIGN_PUBLISHER` (the certificate's subject exactly, e.g. `CN=Your Name, O=Your Name, L=City, S=State, C=US`).
  - **Windows, an older exportable certificate:** `WIN_CSC_LINK` (base64 .pfx) and `WIN_CSC_KEY_PASSWORD`. Certificates sold since June 2023 keep their key in hardware or a cloud service and can't be exported, so new ones go the Azure way, or through the certificate company's own cloud signing.
  - Linux packages aren't code-signed the same way; the signed `release-manifest.json` (below) covers them.
- **Release key:**
  1. Make it once, on an offline computer: `node scripts/release.js key --out ~/umbra-release-key`.
  2. Put the printed public key in `src/core/release-keys.js` and release a build with it.
  3. For each release, the workflow attaches `SHA256SUMS`. Run `node scripts/release.js sign --key ~/umbra-release-key --version 0.6.2 --sums SHA256SUMS` and attach the resulting `release-manifest.json` to the release.
- **In the app:** Security > Updates checks only when pressed, because a check tells your network that you run Umbra. It believes a newer version only if the manifest is signed by that key, and it can check a downloaded installer's SHA-256 against it. Until a release key is built in, it says so and doesn't trust any manifest.

### Security review package

- `AUDIT.md`: scope by priority, threat model, the invariants to try to break, where the risk is concentrated, known limits, and how to run everything. Send it to the auditors.
- `tools/fuzz.js` runs in CI (30 seconds) against every decoder of network input, the transaction rules and the wallet parsers. Before an audit, run it for hours: `node tools/fuzz.js --seconds 7200`.

### Batch payments

For payroll, exchanges, faucets and payment processors. One signature (3.3 KB) covers up to 500 payments of 28 bytes each.

```bash
node scripts/wallet.js send-many payouts.csv    # one "address,amount" per line
```

From code: `engine.sendMany({ outputs: [{ to, amount }, ...] })`.

### Signatures and proofs removed from old blocks

An ML-DSA signature is 95% of a transfer: 4,634 bytes with it, 213 without. Once a block is final, its signatures aren't needed to trust it. Validators holding more than 2/3 of stake signed its commit after checking every signature, and a transaction's ID doesn't include its signature, so altering anything still breaks the block.

The proof of a private payment goes the same way, at the same time: it is 96% of such a payment (143 to 448 KB of 150 to 455), the validators checked it before they signed, and the payment's ID covers the proof by its hash, which is what stays. A node that catches up from blocks without proofs checks everything else in them and takes the proofs on the strength of the commit, as it does the signatures.

- `--keep-signatures <n>`: keep them for the newest n blocks (default and minimum 1,000, about 1.1 hours). They are removed a segment of 1,000 blocks at a time, so 1,000 to 2,000 blocks have them. A full ML-DSA-65 block with signatures is about 70 MB, so this bounds the space they take (see the table above).
- `--archive`: never remove them. Run one or two archive nodes for explorers and audits, and so that someone can always re-check every signature and proof from the first block.

Blocks are stored in segments of 1,000 (`db/blocks/`). A whole segment is rewritten without signatures and proofs into a temporary file, flushed in the background, then swapped in. A crash at any point leaves either the old segment or the finished new one. Blocks without signatures or proofs are accepted, from disk or from peers, only when their commit verifies first, and never as new proposals.

### Cover traffic and disguised links

- **`--cover off|low|medium|high|spam`** (or `COVER=` in `start-validators.sh`) sets this node's decoy visits, random contacts and chaff. `spam` is for webhosts that want to add a lot of cover: about 1,800 decoy visits an hour, three at a time, and four times the contacts and chaff. Even then no site gets more than 12 decoy visits an hour from one node.
- **Link shaping.** On links that hide inside HTTPS (wallets and webhosts behind Apache2), every frame is padded to a size class: 1 KB steps up to 4 KB, then 4 KB steps up to 16 KB, then 16 KB steps. Chaff frames go out at random intervals whenever the link is quiet. An observer then can't tell a WireGuard handshake from a vote, or a link carrying a VPN from an idle one, by sizes or rhythm. Volume above the chaff still shows. Validator-to-validator TCP links are left alone.
- **Post-quantum outer TLS.** Wallets offer X25519MLKEM768 first, with browser-ordered AEAD suites. `setup-apache-webhost.sh` turns it on in Apache2 when its OpenSSL is 3.5 or newer.
- The website's **cover meter** shows how much of what the network sends is cover, and whether private traffic is covered.

## 5. Point the apps at the testnet

In `customer-app/`:
1. Copy `launch-kit/testnet/network.testnet.json` to `network.json`. It has `"light": true`, so customers run light wallets. Fill in your seed hostnames.
2. Put `genesis.json` next to it.
3. Push a version tag. GitHub builds the installers.

Customers can then:
* create a wallet,
* press **Request test UMB**,
* stake or run a webhost,
* turn on the **System-wide VPN** on the Mesh page.

The first time they turn on the VPN, the app asks for the admin password to install the helper. It needs WireGuard tools: `sudo apt install wireguard-tools` on Linux, `brew install wireguard-tools` on macOS. On Linux, the VPN helper needs Umbra installed from the `.deb`, not the AppImage.

To run your founder wallet in the app:
1. Start the founder app once with a `network.json`, then close it.
2. Copy your keystore into the folder named on its first screen.
3. Reopen the app and unlock with your passphrase.

## 6. Run it for 2–3 months

* Invite outside validators.
* Publish a bug bounty.
* Practise restarts, adding a validator with a `stake` transaction, jailing and unjailing, and a coordinated upgrade.

## 7. Test the VPN on real machines

On a Linux or macOS laptop:
1. Install the `.deb` or `.dmg`.
2. Turn on the system VPN.
3. Wait for "This computer's traffic is going through peer-…".
4. Check that https://ifconfig.me shows the webhost's IP address.
5. Check that Umbra's own links are outside the tunnel: for the address of a node the wallet is connected to (Network tab, or `wallet.js peers`), `ip route get <address>` on Linux (`route -n get <address>` on macOS) names your usual network interface, not `umbra0` (or `utun…`). For any other address it names the tunnel.
6. Send a small ordinary payment while the VPN is up, and check on the explorer that it arrived.
7. Turn on the kill switch and check that the internet stops between tunnels, while the wallet stays connected and finds the next tunnel. On Linux with the 1.6.0 helper and `nftables`, it stops the moment the kill switch is on, before the first tunnel: `sudo nft list table inet umbra_guard` shows the rules, and the Umbra nodes let through by address and port.
8. Press "Check for leaks" (or run `wallet.js vpn check` in a second terminal) with the VPN off, then with it on: DNS should go through the tunnel, no IPv6 should get out, and websites should see the webhost's address.
9. On Linux, try what the firewall is there for: with a tunnel up, `sudo ip route add 93.184.216.0/24 via <your router>` sends that range around the tunnel as a hostile network could. `curl https://93.184.216.34` must fail at once; without the firewall it would go out directly. Remove the route afterwards.

## 8. Audit, then mainnet

Hire an independent blockchain security firm, such as Trail of Bits, Least Authority, NCC Group or Zellic, and give them `AUDIT.md`. At minimum they should review:
* `src/consensus`
* `src/p2p`
* `src/core/chain.js`, `upgrades.js`, `shared.js`
* `src/light`
* `src/vpn`
* `scripts/vpn-helper.js`

Fix the findings, run the testnet again, then follow **MAINNET.md**.
