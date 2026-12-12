# Mainnet genesis checklist

This walks you from a working testnet to the live Umbra main network (`umbra-1`). Work through it top to bottom and tick each box. Every step that's tooling has been built and tested. The steps that need you, outside people or money are marked **(you)**.

> **Before you start:** run the testnet (LAUNCH.md, stage 1) for at least 2–3 months. Complete the independent audit and fix its findings. Mainnet keys and coins are real, and a mistake in the genesis can't be undone after launch.

---

## 1. Freeze the release

- [ ] Fix everything the audit found, then tag a release commit, for example `v1.0.0`. **(you)**
- [ ] Run `npm test` (17 checks) and `npm run test:network` (16 checks) on the tagged commit. Use a machine where `npm install` succeeded, so the real ML-DSA and ML-KEM are in use.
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
  - `verify-genesis --mainnet` enforces this.
- [ ] Each operator runs `keygen.js` on their own machine and sends you their `public.json`. Never accept or hold anyone else's keystore.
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

    These **can't be changed after launch** without a coordinated upgrade, so decide them now. A higher minimum balance makes fake customers more expensive to create, but excludes small users. **(you)**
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
  - point the download links at the release (see the website README),
  - update the FAQ answer "Is Umbra live?",
  - upload the site.
- [ ] Run your founder wallet in the founder app on a separate online machine.
  - Copy `founder.keystore.json` into its network data folder.
  - Use a `network.json` with `"light": true`, so the founder machine doesn't need to be a validator.

## 8. After launch

- [ ] Watch the live explorer and server logs for the first 24 hours. Every block should show signatures from most validators.
- [ ] Jailed validators show on the website. Contact the operator, fix their node, and have them send an unjail transaction when allowed.
- [ ] Keep the testnet running for trying out upgrades before they reach mainnet.

## Not in the software, still needed

- **Legal (you):** get securities advice before selling, listing or promising value for UMB in any country. Get advice on VPN service obligations (logging and encryption-export rules) in the countries you serve and host in.
- **Windows system-wide VPN:** chance tunnels work on Windows, but routing all traffic needs a Windows helper service. It's the next development item.
- **Webhost pay and fake customers:** receipts are signed by customers, so a webhost can't invent them without a funded wallet for each fake customer. Someone holding many funded wallets could still steer pool money to their own webhost. The minimum balance (`receiptMinBalanceUmb`) sets the cost of doing that. Watch the pool after launch, and raise the minimum in an upgrade if needed.
- **Upgrades:** there is no on-chain governance. A protocol change means agreeing on a halt height with the validators, releasing a new version, and restarting together. Practise this on the testnet first.
