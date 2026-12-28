# Umbra wallet RPC

For exchanges, payment processors and anyone who credits customers' deposits by machine.
The wallet RPC runs inside a full Umbra node and speaks Bitcoin-style JSON-RPC, so most
exchange code that talks to `bitcoind` needs only the differences listed below.

## In short

- **One process.** `node scripts/node.js … --plain --wallet-rpc 8657`. The node checks every
  block itself; the RPC reads each block for payments to and from your addresses.
- **One deposit address per customer** (`getnewaddress`), derived from the wallet's 24-word
  recovery phrase, so a restore brings every one of them back.
- **Final at one confirmation.** Umbra blocks are final when they appear (BFT, more than two
  thirds of the stake signs each one); there are no reorganisations. You can still wait for
  more confirmations if your policy asks for it.
- **Accounts, not coins.** Deposits arrive on their own addresses and are moved ("swept") to the
  wallet's main account automatically, for one 0.001 UMB fee each. Withdrawals are paid from
  the main account. Sweeps are `internal` and never show as deposits.
- **Safe retries.** Give each withdrawal a `request_id`. The same `request_id` always returns the
  same transaction; it is never paid twice, also across a crash or restart.
- **Plain node.** `--plain` turns off everything that isn't blocks and transactions: no cover
  traffic, no chance tunnels to webhosts, no chaff, no VPN, and the node doesn't tell its peers
  which wallet runs it. From 1.7.0 it also keeps the node out of the private route: it passes
  no cells on for others and sends none.

## Setting it up

You need Node.js 24 (Node 22 works, with slower signatures) and the node package
(`umbra-node.zip` from the website, or `app/` from the repository, then `npm install --omit=dev`).

Put the mainnet `genesis.json` in the node's folder: `mainnet/genesis.json` in the repository,
or from umbraproject.net. Check it: `sha256sum genesis.json` must print
`dc24c30a93a5230c690c1b738af8ec3a8d19a5ccffabf24abcd1b33d18a15a90`.

```bash
# 1. the exchange's wallet (asks for a passphrase), and its 24-word recovery phrase
node scripts/keygen.js --out /var/lib/umbra-exchange
cp deploy/mainnet/network.mainnet.json network.json     # (it reads genesis.json from its own folder)
node scripts/wallet.js phrase --data /var/lib/umbra-exchange --network network.json
#    write the words down offline; anyone with them has the wallet

# 2. the RPC password, 16+ characters, readable by the service only
openssl rand -base64 32 > /etc/umbra/rpc-password && chmod 600 /etc/umbra/rpc-password

# 3. run the node with the wallet RPC
node scripts/node.js --data /var/lib/umbra-exchange --genesis genesis.json \
  --seeds seed1.umbraproject.net:7447,seed2.umbraproject.net:7447,seed3.umbraproject.net:7447 \
  --no-listen --plain \
  --wallet-rpc 8657 --rpc-password-file /etc/umbra/rpc-password \
  --passphrase-file /etc/umbra/wallet-passphrase
```

The log shows `wallet-rpc   listening on http://127.0.0.1:8657/`. Check it:

```bash
curl -s -u umbra:$(cat /etc/umbra/rpc-password) \
  -d '{"jsonrpc":"1.0","id":1,"method":"getblockchaininfo","params":[]}' http://127.0.0.1:8657/
```

A first start reads the chain from block 0 (with `--state-sync` from the checkpoint instead).
Until it has every block, `getblockchaininfo` shows `"initialblockdownload": true` and sending
answers error -28.

### Options

| Option | |
|---|---|
| `--wallet-rpc <port>` | serve the RPC on this port |
| `--rpc-password-file <f>` | the password (or `UMBRA_RPC_PASSWORD`); 16+ characters, required |
| `--rpc-user <name>` | user name for Basic auth (default `umbra`) |
| `--rpc-host <ip>` | default `127.0.0.1`. Any other address also needs `--rpc-allow-remote` |
| `--plain` | blocks and transactions only (recommended for every exchange node) |
| `--watch-only <file>` | no keys: follow the addresses in the file (one per line) |
| `--sweep-min <UMB>` | sweep deposits of at least this much (default 0.01) |
| `--no-sweep` | leave deposits where they land |
| `--rpc-backup-dir <dir>` | where `backupwallet` writes (default `<data>/backups`) |
| `--prune-bodies <n>` | works, but the RPC then can't rescan blocks older than `n` |

## Security

- **The RPC listens on 127.0.0.1 only** unless you pass `--rpc-host` and `--rpc-allow-remote`.
  It speaks plain HTTP: reach it from other machines through SSH, WireGuard or a TLS proxy,
  never over the open internet.
- **Basic auth**, compared in constant time. Five wrong passwords from one address within a
  minute lock that address out for a minute.
- **Keys** stay in the encrypted keystore in `--data`. The node needs its passphrase to sign
  (`--passphrase-file`, owner-only). Nothing in the RPC exports a key or the recovery phrase.
- **Watch-only.** Keep the deposit server apart from the keys: make addresses on the signing
  node (`getnewaddress`), list them (`listaddresses`), and run a second node with
  `--watch-only addresses.txt`. It lists the same deposits and cannot send.
- **Files** in `<data>/walletd/` are owner-only (0600 in a 0700 folder). They don't hold keys,
  but they link your addresses to each other: keep them private, as you would the database.
- **`--plain`** keeps the node's wallet address to itself. Without it, an Umbra node proves to
  each peer which wallet runs it, which would tie your hot wallet to the server's IP address.

## Backups

- The **24-word recovery phrase** (and which signature type, normally ML-DSA-65) restores the
  main account and every deposit address. Write it down offline.
- The **keystore file** (`founder.keystore.json`) plus its passphrase does the same.
- **`backupwallet`** (1.6.0) saves what the two above do not carry, with the keystore, in one
  file: the deposit addresses handed out with their labels (`wallet-meta.json`) and the
  `request_id` log (`walletd/requests.jsonl`), so that a restored wallet watches every address
  it gave out and does not pay a retried withdrawal twice. The file goes into `<data>/backups`
  (or `--rpc-backup-dir`), owner-only, under a name the node makes
  (`umbra-backup-<address>-<date>-<label>.umbrabackup`), and is read back and checked before
  the call answers. It opens with the wallet's passphrase and is as private as the keystore:
  nothing in it is unsealed. Call it on a schedule and copy the files off the server (the
  node never deletes one).

  ```bash
  curl -s --user umbra:$PASS --data-binary '{"jsonrpc":"1.0","id":1,"method":"backupwallet","params":["nightly"]}' http://127.0.0.1:8657/
  # {"result":{"file":"/var/lib/umbra/backups/umbra-backup-umb1ab12cd34-20261223-031500-nightly.umbrabackup",
  #            "address":"umb1…","created":"2026-12-23T03:15:00.000Z","bytes":18211,"sha256":"…",
  #            "files":["founder.keystore.json","wallet-meta.json","walletd/requests.jsonl"],"skipped":[],"verified":true}, …}
  ```

  To check a file, and that your passphrase opens it: `node scripts/wallet.js backup-check <file>`.
  To restore: stop the node, `node scripts/wallet.js backup-restore <file> --data <folder> --replace`
  (a wallet already in the folder is kept, in `wallets/<its address>/`), start the node. With no
  `walletd/state.json` in the folder it reads the chain from the first block and lists every
  deposit again; that is all the history there is to restore.
- Without such a file, `<data>/walletd/` holds the deposit history and the `request_id` log.
  Losing it loses nothing on the chain: after a restore from the phrase, call `getnewaddress`
  as many times as you had addresses (they come back in the same order), then
  `rescanblockchain 0`. Labels and request IDs are gone in that case.

## Methods

Amounts are in UMB (up to 6 decimals; strings or numbers). Times are Unix seconds.
Params can be a list (in the order below) or an object with the names below.

### Chain

| Method | Returns |
|---|---|
| `getblockcount` | the newest block's height |
| `getbestblockhash` | its hash |
| `getblockhash height` | the hash of the block at `height` |
| `getblockchaininfo` | `chain`, `blocks`, `headers` (best peer), `bestblockhash`, `initialblockdownload`, `peers` |
| `getnetworkinfo` | `connections`, `plain`, `version` |
| `getinfo` | both of the above with `getwalletinfo` |
| `help` | the method names |

### Addresses

| Method | Returns |
|---|---|
| `getnewaddress [label]` | a new deposit address (`umb1…`, 44 characters) |
| `validateaddress address` | `isvalid`, `ismine`, `iswatchonly`, `index`, `label` (`getaddressinfo` is the same) |
| `listaddresses` | every address with `index` (0 = main account), `label`, `balance` |

Addresses are `umb1` followed by 40 hex characters, lower case. There is no checksum beyond
that format, so check withdrawals' addresses with `validateaddress` before sending.

### Balances and deposits

| Method | Returns |
|---|---|
| `getbalance` | everything the wallet holds, less any vesting lock |
| `getbalances` | `total`, `main`, `spendable` (main, less what is being sent), `on_deposit_addresses` (not yet swept), `sending`, `locked`, `staked` |
| `getreceivedbyaddress address [minconf=1]` | the total ever received on an address |
| `listreceivedbyaddress [minconf=1] [include_empty=false]` | per address: `amount`, `confirmations`, `txids` |
| `listtransactions [label="*"] [count=10] [skip=0] [include_internal=false]` | entries, oldest first, newest `count` |
| `listsinceblock [blockhash or height] [target_confirmations=1] [include_internal=false]` | `transactions` after that block, and `lastblock` to ask from next time |
| `gettransaction txid` | `amount` (net), `fee`, `confirmations`, `status`, block fields, `details` (one per payment) |

An entry (in `listtransactions`, `listsinceblock` and `details`):

```json
{
  "address": "umb19ec0…",      // yours: where it arrived (receive) or what paid (send)
  "category": "receive",       // receive | send | internal (sweeps, only with include_internal)
  "amount": 125.5,             // negative for send
  "fee": -0.001,               // send only, on the transaction's first entry
  "label": "customer-1",
  "from": "umb1b1bf…",         // receive; "to" on a send
  "vout": 0,                   // which payment of a batch transaction
  "confirmations": 3,
  "blockhash": "…", "blockheight": 64410, "blockindex": 2, "blocktime": 1797969717,
  "txid": "…", "time": 1797969717,
  "status": "confirmed",       // confirmed | pending (sent, not in a block) | failed
  "comment": "…", "request_id": "…"   // on your own sends, when given
}
```

A batch payment that pays several of your addresses gives one entry per address, with the
same `txid` and different `vout`. Credit by (`txid`, `vout`), not by `txid` alone.

**Polling.** Keep the last `lastblock` you processed, call `listsinceblock <it>` every few
seconds, credit every `receive` entry you haven't seen (by `txid` and `vout`) once it has your
required confirmations, then store the new `lastblock`. A block every 4 seconds; most have no
payments of yours.

### Sending

| Method | Returns |
|---|---|
| `sendtoaddress address amount [comment] [comment_to] [subtractfeefromamount=false] [request_id]` | the txid |
| `sendmany "" {"address": amount, …} [minconf] [comment] [subtractfeefrom] [request_id]` | the txid |
| `estimatefee` | the fees |
| `sweepdeposits` | txids of sweeps started now (they also run by themselves after each block, and for every deposit address once after a start) |
| `rescanblockchain [start_height=0]` | reads blocks again, adding what is missing; never lists anything twice |
| `backupwallet [label]` | saves a backup file (see "Backups") and returns `{file, address, created, bytes, sha256, files, skipped, verified}`. `label`: up to 40 letters, digits, `.`, `_`, `-`. Never a path, and never over an existing file. Error -13 on a watch-only node |

- **`request_id`** (last parameter, up to 128 characters): your withdrawal's own ID. Calling
  again with the same one returns the first call's txid and sends nothing. The transaction is
  signed and written to disk before it goes to the network, so after a crash the same
  transaction goes out again at start, never a second one.
- **Fees.** 0.001 UMB for each started 8 KB a transaction takes. A payment is about 5 KB (a
  wallet's first one, which carries its public key, too), so 0.001 UMB. A batch (`sendmany`,
  2 to 500 recipients, one signature) pays 0.001 UMB per 4 recipients.
- `subtractfeefromamount` isn't supported (the fee is fixed and small).
- **Pending and failed.** A sent transaction is `pending` until it is in a block, usually the
  next one. If it can no longer go in (another transaction used its nonce, which this service
  never does by itself), it becomes `failed` with a `reason`, and nothing was paid.
- At most 256 of the main account's transactions wait at once; use `sendmany` for bursts.

### Hash locks

A payment that waits for a secret: the "hash-locks" network upgrade (`src/core/htlc.js`).
The sender sets coins aside for one recipient under the SHA-256 hash of a 32-byte secret
and a block height. Before that height, the secret releases them to the recipient. From
that height on, they go back to the sender. Two chains that both have this can trade with
no one in between: the same hash locks a payment on each, and claiming one shows the
secret that claims the other.

The upgrade is experimental. It is off until the network's validators vote it in (each with
`--signal hash-locks`), or a new network's genesis lists it. `getblockchaininfo` says
whether it is on (`hash_locks`), and how long a block takes (`block_seconds`).

| Method | Returns |
|---|---|
| `htlclock address amount hash until [request_id]` | `{txid, id, until}`: the lock's transaction and its id |
| `htlcclaim id secret [request_id]` | the txid of the claim |
| `htlcrefund id [request_id]` | the txid of the refund |
| `gethtlc id` | one lock, open or closed, whoever made it |
| `findhtlcs hash` | every lock under that hash, whoever made them |
| `listhtlcs [open_only=false]` | the locks to or from this wallet's addresses |

- **`hash`**: 64 hex characters, the SHA-256 of the secret's 32 bytes. **`secret`**: those
  32 bytes as 64 hex characters.
- **`until`** is a block height, not a time. A claim can go into any block before it, a
  refund into that block or any later one. It can be from 2 blocks to 1,296,000 blocks
  ahead (60 days at 4 seconds a block). Blocks can come slower than `block_seconds` when
  validators are down, never faster, so a lock never ends earlier in time than its count of
  blocks says, and can end later.
- **`id`** is the lock's own address (`umb1…`), where the coins sit while it is open. No key
  signs for it. `gethtlc`, `htlcclaim` and `htlcrefund` take that id or the lock's txid
  (`gethtlc` also the txid of the claim or refund that closed it).
- **Who pays the fee.** Anyone may send a claim or a refund, and the coins only ever go to
  the lock's recipient or back to its sender. `htlcclaim` signs with the recipient's own
  key when this wallet has it, and the 0.001 UMB then comes out of what the claim pays: an
  address with nothing on it can claim. Otherwise the main account pays.
- **`gethtlc`** answers `{id, txid, state, from, to, amount, hash, until, blocks_left,
  height, blockhash, time, confirmations, mine}` with `state` one of `open`, `claimed`,
  `refunded`, and for a closed lock `spend: {txid, height, blockhash, time, confirmations,
  secret}`. The secret is there once the lock was claimed: that is how the other side of a
  trade learns it. It covers every lock in the blocks this node has read, so run it on a
  node that keeps every block (no `--prune-bodies`); the index is in `htlc.jsonl`.
- A lock shows in `listtransactions` as a payment out (to the lock's id), and a claim or
  refund as a payment in to whichever of your addresses it paid.
- **In the explorer.** The public API and the app's Ledger tab show hash locks too, without
  the wallet RPC. A lock's transaction carries `data: {lock, hash, until}`; a claim or refund
  carries `data: {lock}` (a claim also `secret`) and, when the node's index reaches back to
  the lock, `to` and `amount` say whom it paid and how much, with `lockedBy`, `lockedFor`,
  `hash` and `until` in `data`. `/api/address/<the lock's id>` answers with `hashLock`:
  `{state, from, to, amount, hash, until}`, `refundable` while open, and `secret` and
  `closedBy` once claimed. An ordinary address's page lists the open locks it is part of
  under `hashLocks`, and a claim or refund of a lock appears on the pages of the lock's
  sender and recipient, whoever sent it. There its `direction` is `in` for the address it
  paid, `out` on the lock's own page, `fee` for a third party that only sent it, and `none`
  for the other side. The index covers recent blocks (100,000 by default); for older locks
  use `gethtlc`.
- A wrong secret, a claim after the end, a refund before it and a closed lock are refused
  with -26. An unknown id is -5.

### Errors

Bitcoin Core's codes where one fits:

| Code | |
|---|---|
| -32700, -32600, -32601, -32602 | parse error, invalid request, unknown method, bad parameters |
| -3 | bad amount (not positive, or more than 6 decimals) |
| -4 | wallet error |
| -5 | not an Umbra address, or not a transaction of this wallet |
| -6 | insufficient funds (the message says how much is spendable) |
| -13 | watch-only: no keys |
| -26 | the network refused the transaction |
| -28 | the node is catching up: wait until it has every block |

HTTP 401 for a wrong password, 429 while an address is locked out, 413 over 1 MB, 405 for
anything but POST. JSON-RPC 1.0 calls get `{result, error, id}`; 2.0 calls get 2.0 answers.
Batches of up to 100 calls are answered in order.

## Upgrading the node

Stop the node, replace the node package, start it with the same options. The folder is taken
over as it is: the chain, the keystore and `<data>/walletd/`.

- **1.15.2 lists payments out of the private pool as deposits.** From 1.15.1 validators vote
  for private payments by default (PRIVATE-VOTE.md), so they can switch on on mainnet. A private
  payment that pays coins out to one of your addresses shows its recipient and amount on the chain;
  the RPC now lists it like any deposit, as `"category": "receive"` with `"from": null` (its payer is
  not public), and sweeps it. Payments between notes, and coins going into the pool, are nobody's
  deposit and are not listed. Update exchange nodes to 1.15.2 before private payments switch on: a
  node on 1.15.0 or older also stops where the rule `private-room` switches on (LAUNCH.md). Nothing
  else changes: same calls, same files; until private payments are on, the same answers.
- **1.7.1 changes nothing in the RPC either.** It is about validators that are stopped and
  started again (LAUNCH.md has it). An exchange node is no validator and signs no votes; it
  only gains a `consensus` folder in its data folder, with a record file that stays empty.
- **1.7.0 changes nothing in the RPC.** The calls, their answers and the files are the same.
  1.7.0 is about how payments between private notes leave a wallet (LAUNCH.md, "Private
  payments leave through chance tunnels"); the RPC sends and lists public payments only, and
  the times in its answers are block times. A node that comes from 1.4.9 also gains what 1.5.0
  and 1.6.0 added: hash locks and `backupwallet`, both described above.
- **`--plain` keeps the node out of the private route.** It does not offer to pass cells on,
  passes none on and sends none. A node without `--plain` sends cover cells from 1.7.0 (about
  13 MB a day): one more reason to run an exchange node plain.
- **A private payment to one of your addresses** (coins leaving the private pool) reaches its
  block about 15 seconds later than before, because a webhost holds it on its way. It is still
  not listed as a deposit (see below).
- **Fixed in 1.7.0.** `htlclock` asked again with the same `request_id` after its lock was in
  a block answered `"until": null`. It now answers the lock's `until`, as the first call did.
- **Checked** by `tools/rpc-upgrade.js`, which runs the older release's own code and then this
  one on the same folders. An exchange node as 1.4.9 left it (three deposits, their sweeps, a
  withdrawal in a block, and one that was signed but in no block yet) lists the same
  transactions under 1.7.0, field for field; answers each `request_id` with the transaction
  it had; sends the stored withdrawal once; credits new deposits to an old address and to a
  new one; and finds nothing new when it reads every block again.

```sh
mkdir /tmp/umbra-149 && git archive v1.4.9 app | tar -x -C /tmp/umbra-149
node tools/rpc-upgrade.js old /tmp/umbra-149/app /tmp/rpc-upgrade
node tools/rpc-upgrade.js new . /tmp/rpc-upgrade
```

## What it doesn't list

- **Private payments between notes**, and coins your addresses move into the private pool: they
  show no recipient. (From 1.15.2 coins leaving the pool to one of your addresses are listed, above.)
- **Payouts from shared accounts** (multi-signature): the same.
- **Block rewards and webhost pay**: an exchange node shouldn't validate or host; these aren't
  deposits.

`getbalance` always counts them, since it reads balances from the chain's state.

## Differences from bitcoind, briefly

| bitcoind | Umbra |
|---|---|
| wait 6 confirmations | final at 1 (BFT) |
| UTXOs, change | accounts; deposits are swept to the main account |
| `walletpassphrase` | the node unlocks with `--passphrase-file` at start |
| `backupwallet "destination"` | `backupwallet [label]`: into the node's own backup folder, under its own name |
| `fee` from fee rate | 0.001 UMB per started 8 KB |
| addresses with checksums | `umb1` + 40 hex; check with `validateaddress` |
| — | `request_id` on sends; `getbalances.on_deposit_addresses`; `include_internal` |
