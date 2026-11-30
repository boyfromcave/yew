# Running yewd with an isolated signer

Operator guide for the isolated install of decision record Y-W13
(`../decisions/2026-11-29-signer-trust-boundary.md` §5.4, §5.5, §6). Nothing here is applied by
default: a plain `yewd` runs the signer as its child, as the same user (the single-user
install). What each install protects is in `yewd/README.md`, "The signer's trust model".

The steps create OS users and system units, so they are the operator's to run; the commands
are examples for Linux with systemd. What ships in yewd is the mechanism (the options below)
and its tests. The example units and sandbox launchers in this directory were **not run by
the project's tests**; "What was exercised" at the end says what was.

## What you get

| | Single-user default | Isolated |
|---|---|---|
| A compromised façade or engine reads `seed.json` | yes (sealed if the wallet is encrypted) | no: another user's 0700 directory |
| ... replaces the signer's files, runs `yewd-signer init`/`restore` | yes | no |
| ... talks to the signer as the operator (unlock, exports) | yes | no: the façade role, and with `-norpcpassphrase` no passphrase request at all |
| ... sees the wallet passphrase | when typed over the RPC | never, if you unlock with `yewd-signer unlock` and run `-norpcpassphrase` |
| ... views the account | yes | yes (the engine needs the viewing keys) |
| ... substitutes a payment's recipient while unlocked | façade: yes; engine alone: no | the same |

## The parts

| Part | User | Reaches |
|---|---|---|
| `yewd-signer serve` | `yewd-signer` | its directory (0700), the socket directory, the exchange directory |
| `yewd` (façade) | `yewd` | its data directory, the signer's socket, the exchange directory, the node's RPC |
| `yewd-yugen` (engine, run by `yewd` per call) | `yewd`, or sandboxed with `-yugenwrap` | its directory `<datadir>/<net>/yugen`, the node's RPC, the mailbox hosts, descriptors 3 and 4 |
| the operator | your login | the signer's socket (group `yewd`), a terminal |

## Steps

1. **Users and directories** (once, as root):

   ```sh
   useradd --system --home-dir /var/lib/yewd --shell /usr/sbin/nologin yewd
   useradd --system --home-dir /var/lib/yewd-signer --shell /usr/sbin/nologin yewd-signer
   usermod -a -G yewd <operator login>            # the operator reaches the socket
   install -d -m 0700 -o yewd-signer -g yewd-signer /var/lib/yewd-signer
   install -d -m 0700 -o yewd        -g yewd        /var/lib/yewd
   install -d -m 2770 -o yewd-signer -g yewd        /var/lib/yewd-exchange
   ```

   The socket directory `/run/yewd-signer` is made by the unit (`RuntimeDirectory`, mode 0750,
   group `yewd`): only the signer's user and the group `yewd` can reach the socket. The socket
   itself is mode 0666 when roles are on; **the allow-list is the gate** and the directory
   decides who gets as far as the gate. If you cannot use a group, a 0711 directory also works:
   then any local user can connect and is closed out by the allow-list.

2. **The seed** (once, as the signer's user; on a terminal, not in a unit):

   ```sh
   sudo -u yewd-signer yewd-signer -datadir=/var/lib/yewd-signer init
   # or, to restore a recovery phrase kept in a file only that user can read:
   sudo -u yewd-signer yewd-signer -datadir=/var/lib/yewd-signer init -mnemonicfile=/var/lib/yewd-signer/phrase.txt
   ```

   Add `-testnet` or `-regtest` to every `yewd-signer` command with `-datadir` on those networks.

3. **The signer's unit**: `yewd-signer.service` in this directory. Replace the two numbers with
   `id -u yewd` and `id -u <operator login>`:

   ```
   yewd-signer -datadir=/var/lib/yewd-signer serve -socket=/run/yewd-signer/signer.sock \
       -allowuid=<uid of yewd> -adminuid=<uid of the operator> \
       -norpcpassphrase -exchangedir=/var/lib/yewd-exchange
   ```

   - `-allowuid`: the façade role. `-adminuid`: the operator role (every request). Both
     repeatable. The signer's own user is not admitted unless listed.
   - `-norpcpassphrase`: `walletpassphrase`, `encryptwallet`, `walletpassphrasechange`, the
     imports (`importprivkey`, `z_importpqkey`, `importwallet`, a dump's `yugenseed=` line) and
     the exports (`dumpprivkey`, `z_exportwallet`, `backupwallet`) answer an error over the RPC
     that names `yewd-signer`. Leave it out to keep those RPCs: the passphrase then crosses
     the façade, which is the weaker guarantee.
   - `-exchangedir`: the one directory the signer writes dumps and backups to and reads
     imports from, by file name, never through a symbolic link. Without it an isolated signer
     refuses the three. Start `yewd` with `-exportdir=/var/lib/yewd-exchange` so the two agree.
     Files there are written 0660 less your umask; the setgid directory keeps them in group
     `yewd`. A dump holds private keys in the clear: move it out and delete it.

4. **The façade's unit**: `yewd.service` in this directory.

   ```
   yewd -datadir=/var/lib/yewd -signer=/run/yewd-signer/signer.sock \
       -exportdir=/var/lib/yewd-exchange -backendrpcport=<port> -backendrpccookiefile=<file> ...
   ```

   With `-signer=<socket>` the façade never runs `yewd-signer init` or `restore`, and a backup
   named with `-wallet` is refused with the command to run instead (step 7).

5. **Encrypt, unlock, lock** (the operator, on a terminal):

   ```sh
   yewd-signer -socket=/run/yewd-signer/signer.sock encrypt      # asks twice, echo off
   systemctl restart yewd-signer yewd                            # as after ycashd's encryptwallet
   yewd-signer -socket=/run/yewd-signer/signer.sock unlock -timeout=600
   yewd-signer -socket=/run/yewd-signer/signer.sock lock
   ```

   The passphrase is read from the terminal with the echo off, or as one line of standard
   input when that is not a terminal (`systemd-ask-password | yewd-signer ... unlock`). It is
   never an argument or an environment variable. Encrypt a wallet before it has post-quantum
   addresses, or name them as `encryptwallet` over the RPC does: `encrypt -pq=<scheme>:0:<count>`
   (their public keys stay readable while the wallet is locked).

6. **The engine's sandbox** (optional; it also helps the single-user install). Start `yewd` with
   `-yugenwrap=<launcher>`: the engine's command line is appended to it. The launcher must
   **exec its arguments in place** and keep the inherited descriptors **3** (the viewing keys)
   and **4** (the relay to the façade) open; `systemd-run` does neither and cannot be used.
   The value is split at spaces, so put anything longer in a script:

   - Linux: `yewd-yugen-sandbox.bwrap.sh` (bubblewrap): the engine sees its own directory
     read-write, the system read-only, the network, and nothing else of the user's files.
   - macOS: `yewd-yugen-sandbox.macos.sh` with `yewd-yugen.sb` (`sandbox-exec`).

   The engine needs: its binary and libraries (it runs itself again as `prove a|b`), read and
   write in `<datadir>/<net>/yugen`, the node's RPC port and cookie file, outbound TCP to the
   mailbox hosts, the system random source, and memory for the provers. **A wrong profile
   breaks proving**: after any change, send one payment on a test network before relying on it.

7. **Backups and restores.** With `-norpcpassphrase`, `backupwallet` is refused over the RPC.
   Back up as the signer's user by copying `/var/lib/yewd-signer` (while encrypted, the phrase
   and the imported keys are sealed in those files), and `/var/lib/yewd/<net>/yewd` as the
   façade's. To restore a `backupwallet` file made earlier:

   ```sh
   systemctl stop yewd yewd-signer
   sudo -u yewd-signer yewd-signer -datadir=/var/lib/yewd-signer restore -from=<backup> > /tmp/facade-state.json
   install -m 0600 -o yewd -g yewd /tmp/facade-state.json /var/lib/yewd/<net>/yewd/wallet.json
   rm /tmp/facade-state.json            # public material only, but it is the wallet's address list
   systemctl start yewd-signer yewd
   ```

## Checks after setup

```sh
sudo -u yewd cat /var/lib/yewd-signer/seed.json            # must fail: Permission denied
sudo -u yewd yewd-signer -socket=/run/yewd-signer/signer.sock unlock </dev/null
                                                           # must fail: refused (role)
sudo -u nobody yewd-signer -socket=/run/yewd-signer/signer.sock lock
                                                           # must fail: cannot connect, or the connection is closed
yewd-cli walletpassphrase x 60                             # must fail, naming yewd-signer (with -norpcpassphrase)
yewd-cli getbalance                                        # works
```

## What this does not do

- It does not stop a compromised façade from **viewing** the account or from **substituting
  the recipient and amount** of a payment while the wallet is unlocked: the user's intent
  reaches the signer through the façade. Keep unlock windows short, and lock when done.
- It does not protect against root, the kernel, or someone with the machine.
- It does not hide from the engine what the account does; the sandbox only limits what a
  compromised engine can touch on the machine.

## What was exercised

- By the tests (`signer/src/server.rs`, `signer/tests/roles.rs`, `facade/src/yugen.rs`,
  `facade/tests/isolation.rs`): the role of a peer from its user (the user is stated to the
  code under test: no second OS user exists on a build machine), refusals by role, the exchange
  directory's confinement, the three operator commands against the real binary with the
  passphrase on standard input, the socket's mode, the engine's command line under a wrapper
  that execs in place, and the refusal of `-wallet=<backup>` with `-signer=<socket>`.
- Not exercised: two real OS users, the systemd units, the bubblewrap launcher, and proving
  inside either sandbox. The macOS profile was checked only as far as the note in
  `yewd-yugen.sb` says.
