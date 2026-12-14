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
| Double-sign slashing | Signing two conflicting votes costs 5% of stake, and the validator is removed. |
| System-wide VPN | **Linux and macOS:**<br>• When a chance tunnel opens, the computer's traffic goes through that webhost over WireGuard.<br>• Umbra's own links, and every payment that shows the wallet's address, stay outside the tunnel (0.6.2).<br>• WireGuard's pre-shared key comes from the tunnel's ML-KEM secret.<br>• An optional kill switch blocks the internet between tunnels.<br>• A small root helper, installed once with the admin password, does the switching.<br>• Webhost servers run the WireGuard and NAT side.<br><br>**Windows:** not yet. |
| Public API and explorer | A read-only HTTP API on any node. The website shows live height, block time, stake, reserve, webhosts, latest blocks and validators. |
| Reward split | Each block's 2 UMB is split, 60% to the validator who made it and 40% to a webhost pool. Every hour the pool is paid to webhosts by signed customer receipts. Each customer wallet holding 100+ UMB counts once, split across the webhosts it used. Webhost nodes submit receipts automatically. |
| Founder vesting | Part of the founder allocation can be locked in the genesis, unlocking linearly over time. |
| Launch tools | `keygen.js`, `make-genesis.js`, `verify-genesis.js`, the headless `node.js`, systemd units, a Dockerfile, a Caddyfile, and the VPN helper installers. |

The tests are `npm test` (25 checks, then 16 feature checks) and `npm run test:network` (26 checks), plus `npm run test:vpn` (13 checks) and `npm run test:zk` (32 checks, private payments). The network test starts real nodes on localhost and covers:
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

3. Register the webhost from the node's wallet folder so wallets can use it as a VPN (it needs 100,000 UMB staked):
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

Reproduce with `node tools/loadtest.js --validators 1 --senders 2500 --per 40 --rate 6200 --sig ml-dsa-44 --verbose` (or `--rate 5200` without `--sig`).

Per ML-DSA-65 transaction, a validator spends about 170 µs checking the signature, on OpenSSL's thread pool across its cores, and about 100 µs on its main thread. A 4-core validator therefore has room for 5,000+ tx/s with either signature set (not measured here). The rest is bandwidth and disk:

| At 5,000 tx/s, per validator | ML-DSA-65 wallets | ML-DSA-44 wallets |
|---|---|---|
| Transactions in (and about as much out to peers) | about 17 MB/s | about 13 MB/s |
| Blocks that still have signatures (1,000 to 2,000 of them) | up to about 140 GB | up to about 100 GB |
| Blocks after signatures are removed | about 35 GB a day | about 35 GB a day |

Those are full-load figures. A quieter network uses proportionally less.

### Private payments

Private payments are experimental and off unless the network switches them on (PRIVACY-DESIGN.md). Where they are on, every block has room for them apart from its 25,000 ordinary payments: 32 payments that can spend two notes by default, 8 a second. The room is counted by the work of checking a proof, so other sizes take more or less of it: a payment that can spend 4 or 8 notes takes 1.75 or 3.25 times as much; from 0.6.2, a payment that one note covers takes five eighths (51 a block, 12 a second) and coins moved in from a public balance a quarter (128 a block, 32 a second). The number is the genesis parameter `maxShieldedPerBlock` (4 to 256).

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

What a validator needs: proofs are checked on worker threads, half the cores by default (`--zk-threads`, 1 to 8), and one thread checks about 11 two-note payments a second (18 one-note ones, 38 of coins moved in: the same work either way, since the room is counted by it). The default room keeps one thread two thirds busy when every block is full; with 4 cores (two threads) a full block's proofs take 1.3 of the block's 4 seconds, and a node that is catching up checks proofs three times as fast as the chain can add them. To give a new network another number, allow about half of what its validators' proof threads can check in a block: threads x 11 x 4 x 0.5. A full block of private payments is 4.8 MB. If every block were full, a node would hold about 10 GB of recent blocks and grow by 3 GB a day behind them, because proofs are removed from old blocks along with signatures (see "Signatures and proofs removed from old blocks"); an archive node keeps everything, 103 GB a day at that load. `--metrics-port` shows the private payments and proofs that are waiting and the proofs checked.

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
- **Experimental upgrades are the other way round:** a validator votes for one only when started with `--signal <name>` (today that is `shielded`, private payments).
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

- **It is off unless you switch it on.** The proof system follows published constructions, but this implementation has had no outside audit.
  - A new network: add `"shielded"` to `params.features` in the ceremony file (`make-genesis.js` prints which upgrades are on from block 0), and set `params.maxShieldedPerBlock` if the default room of 32 a block doesn't suit its validators ("Throughput" above says how to choose).
  - A running network: each validator that wants it starts with `--signal shielded`. It then locks in and activates like any upgrade (next section). Without that flag a validator never votes for it.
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
  The node fetches the state at that height and checks everything against the hash before using it: the state root, the validator sets, the commit and the supply. Then it follows the chain from there. Nodes keep the 3 newest checkpoints (every 1,000 blocks), so use a recent one.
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

- **Code signing:** add these repository secrets and the release workflow signs:
  - macOS: `CSC_LINK` (Developer ID Application certificate, base64 .p12), `CSC_KEY_PASSWORD`, and `APPLE_ID`, `APPLE_APP_SPECIFIC_PASSWORD`, `APPLE_TEAM_ID` for notarization;
  - Windows: `WIN_CSC_LINK` and `WIN_CSC_KEY_PASSWORD`.

  Without them it builds unsigned installers, as before. The certificates come from Apple's Developer Program and a Windows code-signing certificate authority.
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
7. Turn on the kill switch and check that the internet stops between tunnels, while the wallet stays connected and finds the next tunnel.

## 8. Audit, then mainnet

Hire an independent blockchain security firm, such as Trail of Bits, Least Authority, NCC Group or Zellic, and give them `AUDIT.md`. At minimum they should review:
* `src/consensus`
* `src/p2p`
* `src/core/chain.js`, `upgrades.js`, `shared.js`
* `src/light`
* `src/vpn`
* `scripts/vpn-helper.js`

Fix the findings, run the testnet again, then follow **MAINNET.md**.
