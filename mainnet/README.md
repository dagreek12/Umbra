# Umbra mainnet: umbra-5

`genesis.json` is the first block of the Umbra mainnet. It started on 18 December 2026, 00:00 UTC.

| | |
|---|---|
| Chain ID | `umbra-5` |
| Genesis hash | `0fd613338f5c18a4820e83bee0f14cfd64911b5270c25c6d40ac710866b568d0` |
| SHA-256 of `genesis.json` | `dc24c30a93a5230c690c1b738af8ec3a8d19a5ccffabf24abcd1b33d18a15a90` |
| Validators at launch | 7, with 40,000,000 UMB staked |
| Validator stake | 2,000 UMB; the 1,000 largest stakes sign blocks |
| Unstaking wait | 453,600 blocks (about 21 days) |
| Seed nodes | `seed1.umbraproject.net:7447`, `seed2.umbraproject.net:7447`, `seed3.umbraproject.net:7447` |

## Check your copy

Before you run a node or a wallet with this file, check it:

```bash
sha256sum genesis.json                                  # must print dc24c30a…a15a90
node scripts/verify-genesis.js genesis.json --mainnet   # must print the genesis hash above
```

A node also prints the genesis hash when it starts. If any of these differ, your copy is not this network's: get it again from this repository.

## Use it

Wallet app: put `genesis.json` next to a `network.json` like this one, in the app's folder or in `~/.config/Umbra/`:

```json
{
  "mode": "network",
  "light": true,
  "genesis": "genesis.json",
  "seeds": ["seed1.umbraproject.net:7447", "seed2.umbraproject.net:7447", "seed3.umbraproject.net:7447"],
  "listen": false
}
```

Use `"light": false` to run a full node in the app instead.

Server node:

```bash
node scripts/node.js --data ~/umbra-data --genesis genesis.json --port 7447 \
  --seeds seed1.umbraproject.net:7447,seed2.umbraproject.net:7447,seed3.umbraproject.net:7447
```

The genesis can't change. A file that differs from this one, even by one character, is a different network.
