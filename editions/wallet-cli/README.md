# Umbra wallet (command line)

This is a standalone light wallet for Umbra. It needs no display, no Electron and no app, so it works on servers and over SSH. It can:
* check your balance,
* send, stake, unstake and unjail,
* run a webhost,
* request test coins,
* make private payments (experimental, on networks that have switched them on),
* switch on the system-wide VPN.

It checks blocks by their validators' signatures and your balance with a cryptographic proof, the same way the app does. After a while unused it doesn't read every block made since: it goes to the newest one in a single step when enough of the validators it already knows signed it.

## Install (once)

You need Node.js 20 or newer (`node -v`). Node.js 24 is faster: its OpenSSL has ML-DSA built in, so checking each block's validator signatures takes a fraction of the time.

```bash
cd umbra-wallet
npm install
```

## Point it at your network

Put your network's two files in this folder:
* `genesis.json`, from your genesis ceremony,
* `network.json`: copy `network.example.json`, then replace the seed names with your servers.

```bash
cp /path/to/genesis.json .
cp network.example.json network.json
nano network.json
```

For the local test network on your laptop, use this `network.json`:

```json
{ "mode": "network", "light": true, "genesis": "genesis.json", "seeds": ["127.0.0.1:7447"], "listen": false }
```

## Use it

```bash
./umbra-wallet create                  # new wallet (asks for a passphrase)
./umbra-wallet create --sig ml-dsa-44  # or: smaller, faster signatures (see below)
./umbra-wallet balance
./umbra-wallet faucet                  # test networks only
./umbra-wallet send umb1... 25
./umbra-wallet send-many payroll.csv   # up to 500 payments in one transaction
./umbra-wallet stake 100000
./umbra-wallet backup ~/usb            # the wallet as one file (see "Backing up")
./umbra-wallet help                    # every command and option
```

To run it from anywhere as just `umbra-wallet`:

```bash
npm link            # or: sudo npm link
umbra-wallet balance
```

## After two weeks away

The wallet trusts the validators it knows for two thirds of the network's unstaking wait (14 days with the usual 21). Away for longer, it needs the height and hash of a recent block from a source you trust (the network's website, a node's log, another wallet) and stops with a message saying so until you give one:

```bash
./umbra-wallet balance --checkpoint 184000:9f2c…
```

It checks that block with the nodes before using it. Once it has caught up, it needs no checkpoint again while you use it at least every two weeks.

## Private payments (experimental)

A private payment shows no sender, no recipient and no amount on the ledger. Coins move into private "notes" first; a payment between notes carries a zero-knowledge proof built from SHA-3 only. The network has to have the `shielded` upgrade switched on (`./umbra-wallet upgrades` shows it).

```bash
./umbra-wallet private                          # your private address (uz1...), private balance and notes
./umbra-wallet shield 50                        # move 50 UMB from your public balance into a private note
./umbra-wallet send-private uz1... 20 --note "thanks"   # pay a private address; only the recipient reads the note
./umbra-wallet unshield 10                      # back to your public address (or --to umb1...)
./umbra-wallet combine                          # merge up to eight of your smallest notes into one
./umbra-wallet private --rescan                 # read every private payment again, if a note seems to be missing
```

What to expect:

* **Each command reads the private payments made since last time first**, about 3 KB each, and checks every one against the state the validators signed. A node can keep the wallet waiting, but can't show it a payment that isn't on the chain or a false set of notes to hide in. A new wallet starts at the pool as it finds it, so use it once (any command that connects) soon after `create`; a wallet restored from its 24 words reads everything, which takes a while on a busy network.
* **Making the proof takes about a second or less** (0.3 s for the usual payment on a recent computer), then the command waits for the block (`--no-wait` returns as soon as the payment is sent). A block has room for 32 private payments of the usual size beside its ordinary ones.
* **Fees:** 0.025 UMB to move coins in (`shield`), 0.0625 UMB for a payment that one of your notes covers, 0.1 UMB for one that spends up to 2 of your notes, 0.175 up to 4, 0.325 up to 8. The wallet picks the smallest that fits. A payment that needs more than 8 notes first combines them, a block at a time, and says so.
* **How a payment leaves the wallet (1.7.0).** `send-private`, `unshield` and `combine` go into a chance tunnel and are passed on by three webhosts, each of which opens one layer of encryption: the first sees your wallet and not the payment, the last sees the payment and not your wallet. Before, the nodes the wallet was linked to saw that it handed over a private payment. The wallet waits for a tunnel (seconds as a rule, 75 at most) and says where the payment went; the second webhost then holds the payment for a random time, 15 seconds on average and a minute at most, so that its block says little about when it left. `--route require` sends by that way or not at all; `--route off` sends the old way; the default, `prefer`, uses the route whenever one can be had and says so when none can. `./umbra-wallet private` shows whether there is one. Know its limits: this wallet connects, pays and leaves, so the first webhost can take its cell for a payment and, while few wallets are online, guess which one; a wallet that stays open (the app, or `./umbra-wallet watch`) also sends cells that hold nothing, which is what makes that a guess, and the app can send quietly: a payment then waits for one of those cells and leaves in its place. A command that pays and ends cannot wait like that, so where the settings ask for `"quiet"` this wallet sends by the route only, as with `--route require`. [PRIVACY-DESIGN.md](https://github.com/dagreek12/Umbra/blob/main/app/PRIVACY-DESIGN.md), section 9, has the rest.
* **What stays visible:** `shield` and `unshield` are public, with their amounts and your public address. Payments between private addresses are not. Putting an amount in and taking the same amount out soon after links the two.
* **It is experimental.** The design follows published cryptography, but this implementation has had no outside audit. Keep amounts small. [PRIVACY-DESIGN.md](https://github.com/dagreek12/Umbra/blob/main/app/PRIVACY-DESIGN.md) has the details.

## Choosing a signature set

Every transaction carries a post-quantum ML-DSA signature, and you choose its parameter set when you create the wallet:

| | ML-DSA-65 (default) | ML-DSA-44 (`create --sig ml-dsa-44`) |
|---|---|---|
| Security (NIST category) | 3 | 2 |
| Signature | 3,309 bytes | 2,420 bytes |
| Work for the network to check it | about 170 µs | about 110 µs |

Both are FIPS 204 and resist quantum computers. ML-DSA-44 makes each of your transactions 27% smaller and lets the network carry more of them. The choice is fixed for the wallet's lifetime, because your address is derived from your key. ML-DSA-44 wallets need validators on version 0.5.0 or later; recovery phrases, receive addresses, notes and shared accounts need 0.6.0.

## Paying many people at once

`send-many` pays 2 to 500 recipients with one transaction and one signature. Give it a file with one `address,amount` line per recipient (`address amount` works too):

```
umb1f3c9a0…,25
umb17be210…,12.5
```

* Each address may appear once.
* The fee is 0.001 UMB for every 4 recipients, so 100 payments cost 0.025 UMB instead of 0.1 UMB.
* On the network a batch costs about 107 bytes per payment instead of about 4,800. That is how the network reaches 12,500 payments a second.
* Either every payment in the file goes through or none does.

## Which wallet it opens

By default it opens the same wallet as the Umbra app for that network: `~/.config/Umbra/network-<chain id>/founder.keystore.json` on Linux, `~/Library/Application Support/Umbra/…` on macOS.

To use a different wallet, pass a folder:

```bash
./umbra-wallet balance --data ~/my-wallet
```

To open a key made with `keygen.js`, copy its `founder.keystore.json` into that folder first. This is how you open your founder wallet:

```bash
mkdir -p ~/founder-wallet
cp /path/to/keys/founder/founder.keystore.json ~/founder-wallet/
./umbra-wallet balance --data ~/founder-wallet
```

## Backing up

```bash
./umbra-wallet backup ~/usb                      # writes umbra-backup-<address>-<date>.umbrabackup into ~/usb
./umbra-wallet backup-check ~/usb/umbra-backup-…  # is it whole, whose wallet is it, does my passphrase open it?
./umbra-wallet backup-restore ~/usb/umbra-backup-… --data ~/restored
```

A backup is one file with the sealed keys and the wallet's own records: receive addresses, labels, contacts. `backup` asks for the passphrase and tries it on the copy before it writes anything, since a backup only helps if you can open it; the file is then read back and checked. Nothing in it is unsealed, so it is as private as the wallet's folder, and worth nothing without the passphrase.

It holds no coins and no history (any node gives those back), so an old backup still restores the whole balance. `backup-restore` into a folder that has a wallet needs `--replace`, and keeps that wallet in `wallets/<its address>/`. The 24-word recovery phrase (`./umbra-wallet phrase`) restores the keys too, without the labels and contacts.

## In scripts

* Set `UMBRA_PASSPHRASE` or pass `--passphrase-file <file>` to skip the prompt.
* Add `--json` for output a script can read.
* Add `--no-wait` to return as soon as a transaction is sent.

```bash
./umbra-wallet balance --json --passphrase-file ~/.umbra-pass
```

## System-wide VPN

`./umbra-wallet vpn on --kill-switch` routes this computer's traffic through chance tunnels until you press Ctrl+C. The wallet's own links, and every payment that shows your address, stay outside the tunnels: sent through a webhost, they would tie your wallet to everything else leaving it. It works on Linux and macOS, and needs WireGuard tools plus the helper installed once:

```bash
sudo bash deploy/vpn/install-helper-linux.sh "$(command -v node)" "$PWD/scripts/vpn-helper.js" "$USER"
```

(On macOS use `deploy/vpn/install-helper-macos.sh`; on Windows install WireGuard for Windows first, then run `deploy\vpn\windows\install-helper-windows.ps1` with the SID that `whoami /user` shows, as administrator. If the helper is missing, `vpn on` prints the exact command for your folder.)

On Linux the helper keeps a firewall next to the tunnel (it needs `nftables`; run the installer again if your helper is from before 1.6.0, `vpn on` says so). With it:

- `--kill-switch` blocks the internet from the moment the command starts, not only between tunnels. The wallet's own links stay open, by address and port, so it can find a webhost.
- DNS goes into the tunnel whichever server the system asks, and IPv6 (which the tunnel does not carry) is refused at once.
- A network that hands out its own routes cannot send your traffic around the tunnel.

Run `vpn on` at the computer itself, not over SSH from another network: the tunnel takes that session's answers with it, and with `--kill-switch` the firewall cuts it at once (the wallet refuses to start that way unless you add `--force`).

`./umbra-wallet vpn check` looks for leaks from this computer: where DNS goes, whether IPv6 gets out, which address websites see. It works from a second terminal while `vpn on` runs in the first; `vpn on --check` runs it once after the first tunnel. On macOS the VPN works on routes alone: the kill switch blocks between tunnels.

The command-line wallet makes its HTTPS links with Node's TLS, which a network that inspects TLS can tell from a browser's. The desktop app makes them with its browser engine.

### Through webhosts behind Apache2

Webhosts set up with `setup-apache-webhost.sh` look like ordinary HTTPS websites. The wallet's tunnel to them is an HTTPS connection to that site on port 443, and WireGuard travels inside it. You don't need to set anything up for this: the wallet uses these webhosts whenever it meets them.

```bash
./umbra-wallet webhosts                                      # which webhosts offer a VPN, and which are behind HTTPS
./umbra-wallet vpn on --kill-switch                          # any VPN webhost, met by chance
./umbra-wallet vpn on --via wss://host1.example.com/assets/3f9c…   # only that webhost
./umbra-wallet vpn on --seed wss://host2.example.com/assets/8d1e…  # add an entrance without editing network.json
```

- With the VPN on, the wallet also connects to webhosts at the address they registered on the chain, so it isn't limited to your seeds.
- Your links to Umbra nodes (seeds, connected peers, the current webhost) stay outside the tunnel, also the ones opened while a tunnel is up: a node is dialled only once its address has been routed around the tunnel, and a link says nothing before that has been checked. A payment that shows your address is sent on those links only. With the kill switch on, the wallet can still reach the next webhost while everything else is blocked. To your provider those links look like HTTPS visits to the webhosts' websites. Addresses already looked up are remembered, because DNS is blocked between tunnels.
- When the tunnel moves to another webhost, routes are updated before the old ones are removed, so nothing slips out unprotected during the switch.

`vpn on` shows how each tunnel runs, for example: `connected via peer-3a9f01, inside HTTPS to 203.0.113.7 (looks like a website visit); Umbra's own links and the payments that show your address stay outside the tunnel`.

Inside that HTTPS connection, every message is padded up to one of a few fixed sizes and the link carries decoy messages when it's idle. Your provider sees the same packet sizes and timing whether you're browsing, downloading or doing nothing.

### Running a webhost behind Apache2

On the webhost server, after `setup-apache-webhost.sh` and starting the node with `--vpn-server 51820` and the `--ws-*` flags it printed, register from the node's own wallet folder:

```bash
./umbra-wallet register-webhost wss://host1.example.com/assets/3f9c… --vpn-port 51820 --data /path/to/node/data
```

Registering puts this address on the chain, where anyone can read it. Wallets then find your webhost on their own, but a prober can also learn your secret path. To keep the path private instead, register `host1.example.com:443` and hand out the `wss://` address only in `network.json` files or for `--via`.
