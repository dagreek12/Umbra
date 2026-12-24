# Mainnet genesis checklist

This walks you from a working testnet to the live Umbra main network (`umbra-1`). Work through it top to bottom and tick each box. Every step that's tooling has been built and tested. The steps that need you, outside people or money are marked **(you)**.

> **Before you start:** run the testnet (LAUNCH.md, stage 1) for at least 2–3 months. Complete the independent audit and fix its findings. Mainnet keys and coins are real, and a mistake in the genesis can't be undone after launch.

---

## 1. Freeze the release

- [ ] Fix everything the audit found, then tag a release commit, for example `v1.1.0`. **(you)**
- [ ] Run `npm test` (25 checks, then 27 feature checks), `npm run test:network` (29 checks), `npm run test:vpn` (13) and `npm run test:zk` (34) on the tagged commit. Use a machine where `npm install` succeeded, so the real ML-DSA and ML-KEM are in use.
- [ ] Get code-signing certificates so installers open without warnings. **(you)**
  - macOS: an Apple Developer ID, which costs $99 a year.
  - Windows: an OV or EV code-signing certificate.
  - Add both as GitHub secrets. The release workflow signs automatically once they're there.

## 2. Make the founder key (offline)

- [ ] Use a computer that will never touch the internet again, such as a laptop with Wi-Fi removed or a fresh live-USB. Copy the `founder-app` folder to it, with `node_modules` already installed. **(you)**
- [ ] Run `node scripts/keygen.js --out keys/founder`. Choose a long passphrase, 5 random words or more.
- [ ] Back up `keys/founder/founder.keystore.json` and write the passphrase on paper. Store them in **two separate places**, for example a safe and a bank box. **(you)**
- [ ] Copy **only** `keys/founder/public.json` off the machine.

Use a new key for mainnet. Never reuse a testnet key.

## 3. Recruit validators (you)

- [ ] At least **7 independent operators**, meaning different people or companies, on different hosting providers.
  - No single operator may hold a third of the stake. Equal stakes are the simplest arrangement.
  - `verify-genesis --mainnet` enforces this, and refuses a genesis in which validators don't take turns by stake (`proposer-rotation`: make the genesis with this release's `make-genesis.js`).
- [ ] Each operator runs `keygen.js` on their own machine and sends you their `public.json`. Never accept or hold anyone else's keystore. Until every `public.json` listed in the ceremony is in place, `make-genesis` stops at the first missing one and says which.
- [ ] Agree which 2–3 validators also run the seed and webhost servers. They need a public DNS name, TCP 7447 and UDP 51820 open.

## 4. Build the genesis

- [ ] Copy `launch-kit/mainnet/ceremony.mainnet.json` to `ceremony.json` and fill it in:
  - [ ] `startTime`: about a week ahead, in UTC. No block can be made before this time.
  - [ ] `founder`: the path to your `public.json`.
  - [ ] `validators`: one entry per operator, plus `webhost` addresses for the seed servers.
  - [ ] `params`: the reward split and webhost pay rules. The template has:
    * 60% of each block reward to validators and 40% to the webhost pool,
    * hourly payouts,
    * customer wallets must hold 100 UMB for their receipts to count.

    * 2,000 UMB staked makes a validator (`minValidatorStakeUmb`), and the 100 largest stakes sign blocks (`maxValidators`, 4 to 1,000). The limit keeps someone with a few million UMB from splitting it into hundreds of validators, each voting every round and adding a 3.3 KB signature to every block.

    These **can't be changed after launch** without a coordinated upgrade, so decide them now. A higher minimum balance makes fake customers more expensive to create, but excludes small users. **(you)**
  - [ ] Don't list the founder as a validator: a validator's key lives on a running server, and the founder key stays offline. `verify-genesis --mainnet` refuses it.
  - [ ] `founderLock`: the template locks **60M of your 100M**, vesting linearly over 7,884,000 blocks, which is about one year at 4-second blocks. Locked coins can be staked but not transferred until they vest. Change or remove it as you decide; it's visible to everyone in the genesis. **(you)**
- [ ] Build it:

  ```bash
  node scripts/make-genesis.js --config ceremony.json --out genesis.json
  node scripts/verify-genesis.js genesis.json --mainnet
  ```

  The verify command must end with **"OK: genesis is valid and passes the mainnet launch checks"**.

## 5. Publish and confirm

- [ ] Publish `genesis.json` and its hash in three places:
  - the website's download page,
  - the GitHub release,
  - a signed announcement.
- [ ] Every operator runs `node scripts/verify-genesis.js genesis.json --expect <published hash> --mainnet` and confirms it to you in writing. **(operators)**

## 6. Prepare the servers

- [ ] Each validator follows LAUNCH.md section 4 with the mainnet `genesis.json` and its own keystore. **(operators)**
  - Use `umbra-node.service`, or `umbra-webhost.service` for seed/webhost servers.
- [ ] One seed also runs the public API for the website: `--api-port 8080 --api-host 127.0.0.1` behind `Caddyfile`, at `api.yourdomain.org`.
- [ ] **Don't run a faucet on mainnet.**
- [ ] Start the nodes **before** `startTime`. They connect and wait. The first block is made once the start time passes and validators with more than 2/3 of the stake are online.

## 7. Release the apps

- [ ] In `customer-app/`, put the mainnet `genesis.json`, and copy `launch-kit/mainnet/network.mainnet.json` to `network.json` with your seed hostnames.
- [ ] Bump the version in `package.json` and push a tag. GitHub builds `Umbra.dmg`, `Umbra-Setup.exe`, `Umbra.deb` and `Umbra.AppImage`.
- [ ] On the website:
  - set `API_URL` in `index.html` to `https://api.yourdomain.org`,
  - point the download links at the release (see the README that comes with the website),
  - update the FAQ answer "Is Umbra live?",
  - upload the site.
- [ ] Run your founder wallet in the founder app on a separate online machine.
  - Copy `founder.keystore.json` into its network data folder.
  - Use a `network.json` with `"light": true`, so the founder machine doesn't need to be a validator.

## 8. After launch

- [ ] Watch the live explorer and server logs for the first 24 hours. Every block should show signatures from most validators.
- [ ] Jailed validators show on the website. Contact the operator, fix their node, and have them send an unjail transaction when allowed.
- [ ] Keep the testnet running for trying out upgrades before they reach mainnet.
- [ ] **Update validators one at a time.** Stop one, update it, start it, and wait until its height follows the others' before you stop the next, so that more than 2/3 of the stake is online throughout (five of seven). From 1.7.1 a validator records what it signs and goes on where it was after a restart; the first start of 1.7.1 on each validator is the one restart without that record. See "Validators that are stopped and started again" in LAUNCH.md.
- [ ] **One key, one machine.** Never start a second node with a validator's keystore while the first may still be running. When a validator moves, its data folder's `consensus` folder moves with the keystore.

## Not in the software, still needed

- **Legal (you):** get securities advice before selling, listing or promising value for UMB in any country. Get advice on VPN service obligations (logging and encryption-export rules) in the countries you serve and host in.
- **Windows system-wide VPN:** chance tunnels work on Windows, but routing all traffic needs a Windows helper service. It's the next development item.
- **Webhost pay and fake customers:** receipts are signed by customers, so a webhost can't invent them without a funded wallet for each fake customer. Someone holding many funded wallets could still steer pool money to their own webhost. The minimum balance (`receiptMinBalanceUmb`) sets the cost of doing that. Watch the pool after launch, and raise the minimum in an upgrade if needed. From 1.0.0 a customer counts once for a webhost in a pay period and for 64 webhosts at most (`pay-leaves`, on from block 0 in a genesis made with this release). A customer opens a tunnel every 45 seconds, 80 an hour, so 64 is reached only by one that spreads its tunnels over more than 64 webhosts in an hour; the receipts past that are refused and the customer's service goes on. Recommendation: keep 64 until the network has that many webhosts, then raise it (a rule change: `PARAMS.MAX_HOSTS_PER_CUSTOMER`).
- **Memory and disk of a node (operators):** a node holds the state in memory except the public keys (on disk), about 0.9 KB per account that has ever sent a payment: 0.9 GB per million such accounts, plus up to 128 MB of keys read lately. From a few million accounts start the node with a larger heap (`node --max-old-space-size=8192 scripts/node.js ...`). On disk the keys take 2 KB per account. The genesis fixes the size of the state tree (`stateTreeBits`, a million buckets in a genesis made with this release); `verify-genesis.js` prints it.
- **Upgrades:** there is no on-chain governance. Since 0.6.0 a rule change switches on by itself a day after validators with 80% of the stake run a release that has it (LAUNCH.md, "Network upgrades without a flag day"), so nobody has to restart at an agreed moment; a change that can't wait for that still means agreeing on a halt height and restarting together. Practise both on the testnet first.
- **Slashing and unstaking (you):** from 1.0.0 unstaked coins wait 21 days (`unbondingBlocks`: 453,600 blocks at one block every 4 seconds) and the 5% penalty for a double signature also takes its share of coins that left the stake at the height of the votes or later (`unstake-wait`, on from block 0 in a genesis made with this release; `verify-genesis --mainnet` refuses one without it). You chose 21 days (December 2026). Still yours to decide before launch: whether 5% is the right penalty for your network (both are in the genesis and `params.js`), and, if your block time is not 4 seconds, the `unbondingBlocks` that makes the wait you want. Tell stakers the wait before they stake: the wallets do.
  - What others use (December 2026): the Cosmos Hub waits 21 days and takes 5% for a double signature (0.01% for downtime); Ethereum about 27 hours plus its exit queue, around a week in practice; Solana about two days, to the end of an epoch; Polkadot cut its 28 days to one or two in March 2026, over objections about security. 5% is the common figure.
  - What the wait buys besides the penalty: **a light wallet that was away for longer than the wait trusts validators whose coins may have left**, and nothing would punish them for signing a second chain for it (AUDIT.md, "A light wallet that was away"). Phone wallets are often off for days, and 21 days covers that. A light wallet trusts what it knows for two thirds of the wait (14 days), and past that asks the user for a checkpoint, `height:hash`; so the wait you choose sets how often users who are away must fetch one. Publish a recent one where customers find it: start a node with `--checkpoint-file /var/www/…/checkpoint.json` and it keeps that file current (the node also prints one to its log every hour or so). Start seed nodes and validators that catch up from the genesis with `--trust height:hash` (or `--state-sync`), from a node you run.
  - The cost of 21 days: stakers wait three weeks for unstaked coins, as on the Cosmos Hub. Tell them before they stake.
