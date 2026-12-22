# Become a validator

Validators vote on blocks. We are looking for independent people and companies to run validators on the testnet. This is the step before a mainnet with several validators.

There is no payment for running a testnet validator, and we promise none for later.

## What you need

- A server that stays online: 2 cores, 2 GB of memory, 20 GB of disk, a public IPv4 address and one open TCP port.
- A few minutes a week for updates, and a contact we can reach when something breaks.
- A hosting provider or a country different from the existing validators is a plus: that is the point of the exercise.

## How to join

1. Run a [full node](full-node.md) for a few days.
2. Create a key on your server. The password protects the file and never leaves the server.

   ```sh
   umask 077
   head -c 32 /dev/urandom | base64 > pass.txt
   ./target/release/abium keygen --out validator.json --pass-file pass.txt
   ```

3. Send us the **public key** and the address with the port of your server, through support on [abiumhub.ru](https://abiumhub.ru/me/support) (category "Integration and partnership"). Never send `validator.json` or the password. Nobody from Abium will ask for them.
4. The set of validators is fixed in the genesis. When enough candidates have gathered, we publish a new testnet genesis with all public keys, and everyone starts at the agreed time.

## Start a validator

```sh
./target/release/abium run \
  --data ./data --genesis networks/testnet.json \
  --key validator.json --pass-file pass.txt \
  --listen 0.0.0.0:7001 \
  --peers host-a:7001,host-b:7001,host-c:7001
```

Open the port only for the addresses of the other validators. Strangers cannot get past the handshake, but there is no reason to let them try. Keep the RPC on `127.0.0.1`. [deploy/abium-validator.service](../deploy/abium-validator.service) is a ready systemd unit.

## Rules that keep the network safe

- **Never run one key in two places**, not even for a moment while moving. Two copies can vote for different blocks.
- **Move `sign-state.json` and `sign-lock.bin` together with the key.** They record what the key has signed. Starting without them can produce contradicting votes.
- Never restore the data directory of a validator from an old backup. Download the chain again and keep the latest two files above.
- Use a separate key for every network.
- Keep the clock synchronized. Blocks more than 10 seconds ahead of your clock get no vote.

With n validators the network survives fewer than n/3 failures: one of 4, two of 7. If more are offline, it stops and continues by itself once they return. It never splits into two histories.
