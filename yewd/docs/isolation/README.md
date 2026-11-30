# Running yewd with an isolated signer

Operator guide for the isolated install of decision record Y-W13
(`../decisions/2026-11-29-signer-trust-boundary.md` §5.4, §5.5, §6). The isolated install is not
applied by default: a plain `yewd` runs the signer as its child, as the same user (the
single-user install). One part of this directory is applied by default **on macOS**: yewd runs
the Yugen engine under `sandbox-exec` with `yewd-yugen.sb` itself (decision record §5.6, C6;
`-yugensandbox=0` turns it off, a `-yugenwrap` launcher replaces it). On Linux nothing is
applied by default: proving inside the bubblewrap launcher is not proven yet (the decision
record's C6 row lists what that check needs), so there the sandbox is opt-in. What each install protects is in `yewd/README.md`, "The signer's trust model".

The steps create OS users and system units, so they are the operator's to run; the commands
are examples for Linux with systemd. What ships in yewd is the mechanism (the options below)
and its tests. The example units and sandbox launchers in this directory were **not run by
the project's tests**; "What was exercised" at the end says what was.

## What you get

| | Single-user default | Isolated |
|---|---|---|
| A compromised engine gets a signature, a key or an export from the signer | no: the signer answers those on the façade's channel only | no |
| A compromised engine reads the signer's files, yewd's RPC cookie, the user's other files | macOS: no, the built-in sandbox (unless `-yugensandbox=0`); Linux: **yes** unless it runs under a launcher (`-yugenwrap`): it is the same user (a forged queued payment is not signed there, and a planted seed is not adopted by an encrypted wallet) | no: another user's directory; and the launcher of step 6, which is required, keeps it out of the façade's files |
| A compromised façade reads `seed.json` | yes (sealed if the wallet is encrypted) | no: another user's 0700 directory |
| ... replaces the signer's files, runs `yewd-signer init`/`restore` | yes | no |
| ... unlocks, exports or imports keys, adopts a Yugen seed, clears the sign-once record | yes | no, with `-norpcpassphrase`: the operator's |
| ... sees the wallet passphrase | when typed over the RPC | never, if you unlock with `yewd-signer unlock` and run `-norpcpassphrase` |
| ... views the account | yes | yes (the engine needs the viewing keys) |
| ... **spends** (transparent, Sapling, post-quantum, vault and Yugen funds) while the wallet is unlocked or not encrypted, with no request from the user | **yes** | **yes**: the façade tells the signer what the user wants; no install here changes that |

## The parts

| Part | User | Reaches |
|---|---|---|
| `yewd-signer serve` | `yewd-signer` | its directory (0700), the socket directory, the exchange directory |
| `yewd` (façade) | `yewd` | its data directory, the signer's socket, the exchange directory, the node's RPC |
| `yewd-yugen` (engine, run by `yewd` per call) | `yewd`, inside the launcher of step 6 (required) | its directory `<datadir>/<net>/yugen` (`<net>` is empty on mainnet), the node's RPC, the mailbox hosts, descriptors 3 and 4 |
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
     repeatable. The signer's own user is not admitted unless listed, and one user cannot be
     both (the Yugen engine runs as the façade's user: it must not be the operator).
   - The façade role is not the user alone. The signer gives its **channel** to the first
     connection of an `-allowuid` user that asks after its start, which is `yewd` opening the
     wallet, and to no other connection of that run; a connection without it may only ask
     `hello` and `lock`. So the two services start and restart **together** (the example
     units: `PartOf=`, `BindsTo=`); after a restart the wallet is locked again. If `yewd`
     reports that the signer "did not give this yewd its channel", something else asked
     first: stop both, find out what, start both.
   - `-norpcpassphrase`: `walletpassphrase`, `encryptwallet`, the imports (`importprivkey`,
     `z_importpqkey`, `importwallet`, a dump's `yugenseed=` line) and the exports
     (`dumpprivkey`, `z_exportwallet`, `backupwallet`) answer an error over the RPC that names
     `yewd-signer`; the signer also refuses the façade a Yugen seed (`yugen_adopt_seed`) and
     the sign-once record's `acknowledge_restore` and `import_signed`. (yewd has no
     `walletpassphrasechange`.) Leave it out to keep those RPCs: the passphrase then crosses
     the façade, which is the weaker guarantee.
   - A wallet that an earlier yewd left a Yugen seed for (`legacy-seed.sealed`, or a `seed`
     in `<datadir>/<net>/yugen/wallet.json`): with `-norpcpassphrase` the façade cannot hand
     it over, and every Yugen call says so until you do, once, with the wallet unlocked:
     `sudo -u yewd cat /var/lib/yewd/yugen/legacy-seed.sealed > /var/lib/yewd-exchange/legacy`,
     then `yewd-signer -socket=/run/yewd-signer/signer.sock -signeruid=$(id -u yewd-signer) adopt -from=/var/lib/yewd-exchange/legacy`,
     then remove that copy. The next Yugen call finds the signer holding the seed and
     removes the façade's own copy.
   - `-exchangedir`: the one directory the signer writes dumps and backups to and reads
     imports from, by file name, never through a symbolic link. Without it an isolated signer
     refuses the three. Start `yewd` with `-exportdir=/var/lib/yewd-exchange` so the two agree.
     Files there are written 0660 less your umask; the setgid directory keeps them in group
     `yewd`. A dump or backup is always a new file: a name that exists is refused. A dump
     holds private keys in the clear: move it out and delete it.

4. **The façade's unit**: `yewd.service` in this directory.

   ```
   yewd -datadir=/var/lib/yewd -signer=/run/yewd-signer/signer.sock \
       -exportdir=/var/lib/yewd-exchange -backendrpcport=<port> -backendrpccookiefile=<file> ...
   ```

   With `-signer=<socket>` the façade never runs `yewd-signer init` or `restore`, and a backup
   named with `-wallet` is refused with the command to run instead (step 7).

5. **Encrypt, unlock, lock** (the operator, on a terminal):

   ```sh
   yewd-signer -socket=/run/yewd-signer/signer.sock -signeruid=$(id -u yewd-signer) encrypt   # asks twice, echo off
   systemctl restart yewd-signer yewd                            # as after ycashd's encryptwallet
   yewd-signer -socket=/run/yewd-signer/signer.sock -signeruid=$(id -u yewd-signer) unlock -timeout=600
   yewd-signer -socket=/run/yewd-signer/signer.sock -signeruid=$(id -u yewd-signer) lock
   ```

   The tool expects the signer to run as the tool's own user unless `-signeruid=<uid>` names
   the signer's user, so here, where the signer is `yewd-signer`, give
   `-signeruid=$(id -u yewd-signer)` (with `-socket`, or with
   `-datadir=/var/lib/yewd-signer`, from which the socket's path is derived). It never takes
   the signer's user from the path: not from the owner of the socket's directory nor from the
   owner of `-datadir`, since a symbolic link or a directory another user made (under `/tmp`,
   say) would then name that user and the passphrase would go to it. With `-signeruid`, a
   symbolic link on the socket's path as typed is refused unless the directory holding it is
   root's and writable by no other user (the system's `/var` and `/tmp` links on macOS pass);
   give the real path otherwise. It then checks the directories, the socket and the connected
   process's user against that user before it asks for anything. **The check of the
   connected process's user (the kernel's word for the peer of the connection) is the
   protection**: a passphrase goes only to a process of the signer's user. The walk over
   the path's components and the ownership checks are advisory: they are made before the
   connection, a path can change between a check and the connection, and they exist to say
   early and clearly what is wrong, not to decide whom the tool talks to.

   The passphrase is read from the terminal with the echo off, or as one line of standard
   input when that is not a terminal (`systemd-ask-password | yewd-signer ... unlock`). It is
   never an argument or an environment variable. Encrypt a wallet before it has post-quantum
   addresses, or name them as `encryptwallet` over the RPC does: `encrypt -pq=<scheme>:0:<count>`
   (their public keys stay readable while the wallet is locked).

6. **The engine's sandbox** (**required** here; recommended in the single-user install, and the
   default there on macOS). With `-signer=<socket>`, `yewd` does not run the Yugen engine
   without a launcher: on macOS the built-in sandbox is one, elsewhere give
   `-yugenwrap=<launcher>` (every Yugen call answers "Yugen is off" otherwise). The engine runs as the
   façade's user; the launcher is what keeps it from that user's files (the façade's record
   of queued payments among them) and from the signer's socket. yewd cannot check what a
   launcher does: one that confines nothing passes the check and protects nothing.
   The engine's command line is appended to the launcher's. It must
   **exec its arguments in place** and keep the inherited descriptors **3** (the viewing keys)
   and **4** (the relay to the façade) open; `systemd-run` does neither and cannot be used.
   The value is split at spaces, so put anything longer in a script:

   - Linux: `yewd-yugen-sandbox.bwrap.sh` (bubblewrap): the engine sees its own directory
     read-write, `/usr` and five files of `/etc` read-only, the network, and nothing else of
     the machine: not the façade's other files, not `/run/yewd-signer`, not the node's
     directory. Set `DATADIR` in it (on mainnet `/var/lib/yewd/yugen`: the network part of
     the path is empty there). Its PID namespace (`--unshare-all`) ends every process of the
     run with it, a detached one included. **It shares the host's network namespace**
     (`--share-net`: the mailbox hosts are reached over it, so `--unshare-net` is not
     possible): the engine can connect to every TCP port of the machine and to every
     *abstract* Unix socket (a name that is not a file, which a mount namespace does not
     hide). On a desktop session of the same user that is an escape: an X server listening
     on an abstract socket (`@/tmp/.X11-unix/X0`) that admits the user's local connections
     takes synthetic key presses (input into any window, a terminal included), and a
     session D-Bus on an abstract address reaches the user's systemd manager, whose
     `StartTransientUnit` (what `systemd-run --user` calls) runs any command outside the
     sandbox. **So run the engine headless under the service user** (the isolated install's
     `yewd` user: no graphical session, no session bus, no `systemd --user`; check that
     `loginctl show-user yewd` shows no session and `Linger=no`), never in the single-user
     install inside a desktop login on Linux. Closing the network side as well takes a
     network namespace of its own with a route to the two hosts only, which is the
     operator's to build.
   - macOS: the built-in sandbox applies `yewd-yugen.sb` (`sandbox-exec`), an **allow-list**
     (decision record §5.7): the system's libraries, the engine's own binary, its own
     directory, TCP to the mailbox hosts' ports, and for a host given by name the system
     resolver's socket. Nothing else: no other file anywhere (the user's, the wallet's,
     `/tmp`, other volumes), no other program (no shell, no `open`), no Mach service (no
     LaunchServices, no pasteboard), no Unix socket, no listening socket, no signal to
     another process. `yewd-yugen-sandbox.macos.sh` applies the same profile as a launcher,
     for an operator who changes it; it takes the engine's binary and directory from the
     engine's command line and the hosts' ports from `YEWD_YUGEN_TCP0..3`.

   The engine needs: its binary and the system's libraries (it runs itself again as `prove
   a|b`), read and write in `<datadir>/<net>/yugen` (yewd makes the run's `TMPDIR` inside
   it), outbound TCP to the mailbox hosts, the system random source, the processor count,
   and memory for the provers. It needs **no route to the node and no credential of it**:
   its node calls go through yewd on descriptor 4, nine calls and no other (README, "The
   signer's trust model"). yewd runs it in a session of its own with an environment of a
   short allow-list (`PATH`, `HOME`, `USER`, `LOGNAME`, `LANG`, `LC_ALL`, `LC_CTYPE`, `TZ`,
   `RAYON_NUM_THREADS`, `RUST_BACKTRACE`, and `YEWD_YUGEN_*` for a launcher's own
   parameters): a launcher that needs another variable sets it itself. **A wrong profile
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
sudo -u yewd yewd-signer -socket=/run/yewd-signer/signer.sock -signeruid=$(id -u yewd-signer) unlock </dev/null
                                                           # must fail: refused (role)
sudo -u nobody yewd-signer -socket=/run/yewd-signer/signer.sock -signeruid=$(id -u yewd-signer) lock
                                                           # must fail: cannot connect, or the connection is closed
yewd-cli walletpassphrase x 60                             # must fail, naming yewd-signer (with -norpcpassphrase)
yewd-cli getbalance                                        # works
```

## What this does not do

- It does not stop a compromised façade from **spending**. Whenever the wallet is unlocked
  (or is not encrypted), the façade can have the signer sign payments of transparent,
  Sapling, post-quantum, vault and Yugen funds to recipients of its choice, with no request
  from the user: the signer checks each request against an intent, a preview and a cap that
  the façade itself supplies. Only the user's confirmation on a display the façade does not
  control would close that, and it is not built. Encrypt the wallet, keep unlock windows
  short, lock when done.
- It does not stop a compromised façade or engine from **viewing** the account.
- It does not protect against root, the kernel, or someone with the machine.
- It does not hide from the engine what the account does; the sandbox only limits what a
  compromised engine can touch on the machine.
- **Without a sandbox or a launcher (the single-user Linux default)** the engine is the
  façade's user: it reads the signer's files (the phrase itself when the wallet is not
  encrypted), yewd's RPC cookie (and is then an RPC client that spends while the wallet is
  unlocked), the node's cookie if the node is the same user's, the clipboard and the
  user's other files; it has a planted Yugen seed adopted by a wallet that is not
  encrypted (encrypting the wallet does prevent that one since the second review round:
  the signer asks the operator for the passphrase); it can serve a socket where
  `yewd-signer unlock` connects and take the passphrase typed there (open); it can lock
  the wallet, or encrypt one that is not encrypted with a passphrase of its own (denial).
  Payments that wait for the mailbox hosts are refused there. Give `-yugenwrap`.
- Open in every install (decision record §5.7, §5.9, §5.12): an engine that hides or
  withholds a signed payment cannot get two mined: while yewd's node does not show the
  first in its mempool or a block, a new payment must replace it (`pay_while_undecided`:
  it spends a note of every such payment and of those they replaced; decision record
  §5.13). Left: `pay_again` used on a payment a lying node reported as sent, a
  reorganisation deeper than six blocks past an expiry or a conflict (100 for a mined one), and the façade's node itself, whose word decides what was sent
  or mined (a node that invents blocks or heights, alone or
  colluding with the engine is out of reach); under the macOS profile the engine can still
  tell whether a path exists (the error of a denied call) and use System V semaphores and
  create shared-memory segments, which macOS's sandbox does not mediate (a narrow channel
  to another process of the user); the profile's TCP rules are by port, so the engine
  reaches any host on the mailbox hosts' ports; the Linux pieces (the bubblewrap launcher,
  the subreaper sweep) have never been run on Linux; an engine run without a sandbox can
  read what the system shows of its user's other processes (their arguments and
  environment: give no password on any command line; under the macOS profile, since the
  fifth review round, and under the bubblewrap launcher it cannot); during a run it can
  take up to 256 more processes of the user (2,048 threads on Linux; hard limits since the
  fifth round, so it cannot raise them). The counter stall by paid deposits (§5.8 item 1)
  and the catch-up that never completed (§5.8 item 2) are closed. An engine process left
  after a run is killed when yewd starts, before each run and after it (§5.9 M1, fifth
  round), stopped first and then killed, round after round until two listings in a row
  find none: on macOS it is found by its program's path when it was orphaned (the profile
  lets it run no other program); on Linux the yewd program is a child subreaper, so an
  orphan of the engine is adopted by yewd and every descendant of yewd outside the trees
  of what yewd started (the signer, a live run) is killed whatever its program, plus the
  path rule for what an earlier yewd left (which a process that runs another program or
  hides its executable escapes). A process that forks without pause can still slip
  between a listing and its signals for as long as it keeps that up, bounded by the run's
  process limit; one left after a run does not undo the run's answer, it stops the next
  run from starting.
- Every dump of the wallet carries a `yugenseed=` line (the account seed in the signer's
  custody, the phrase's own too): treat a dump as the keys.
- The signer's channel goes to the first asker after its start. An engine process that
  outlived its façade could be that asker; the units' control group and the launcher
  (`--die-with-parent`, its PID namespace, no socket in its namespace) are what prevent it,
  and yewd kills an engine process no run owns before each run. Run by hand without them,
  that race exists between a façade's end and its restart.

## What was exercised

- By the tests (`signer/src/server.rs`, `signer/tests/roles.rs`, `facade/src/yugen.rs`,
  `facade/tests/isolation.rs`): the role of a peer from its user (the user is stated to the
  code under test: no second OS user exists on a build machine), the channel (first asker,
  resume by secret, the inherited descriptor; against the real binary a same-user connection
  by path gets no key and no signature), refusals by role, the exchange directory's
  confinement (a planted hard link and a FIFO included), the operator commands against the
  real binary with the passphrase on standard input (`adopt` among them), the socket's mode,
  the engine's command line under a wrapper that execs in place, the refusal to run the
  engine without a launcher, the refusal of `-wallet=<backup>` with `-signer=<socket>`, and
  the macOS profile under the real `sandbox-exec` through yewd's own engine run, the test
  binary standing in for the engine (`facade/src/yugen/sandbox_tests.rs`): its directory,
  its `TMPDIR`, its key line, its own binary as a child and the named TCP port work;
  refused are the signer's file and the façade's record beside it, a list of the home
  directory and of `/Volumes`, a file in the user's temporary directory, writes to `/tmp`,
  `/private/var/tmp`, `/Users/Shared` and its own binary, `/bin/sh`, `pbpaste`,
  `/usr/bin/open -g -n` of a harmless application bundle (which is not started),
  LaunchServices, pasteboard, security-server and window-server Mach lookups, Unix sockets
  inside and outside its directory, an unnamed TCP port, a listening socket, the terminal
  and a signal to yewd; yewd's arguments and environment (`KERN_PROCARGS2`), the process
  table (`KERN_PROC_ALL`), another process's path and information, and `sysctl` names
  outside `hw.`, while the processor count, threads and a child of its own binary still
  work (fifth round); a name resolves only when a host was given by name; a data
  directory with a space, behind a symbolic link or named through
  `/System/Volumes/Data` is found by its kernel path. Also there: the session, the
  environment allow-list, and a detached child ending with the run, a double fork with a
  session of its own included (killed by its program's path on macOS; the run does not wait for the
  output pipe it holds). Elsewhere (fourth round, §5.9): the operator's tool taking the
  signer's user from the socket's directory (`signer/src/operator.rs`), a password erased
  from yewd's own arguments as `KERN_PROCARGS2` shows them (`facade/src/argv.rs`; a
  recovery phrase from `yewd-signer`'s, `signer/tests/mnemonic_argv.rs`), the
  façade refusing a FIFO, a link and an oversized file in the engine's directory, and a
  second caller not ending a restarted signer (`facade/tests/isolation.rs`).
- Proving inside the macOS profile (decision record §10, follow-up rows): a regtest run with
  real proofs (deposit, payments, withdrawals, an encrypted wallet, façade restarts) with
  both wallets' engines under the profile; the row for the allow-list profile of the second
  review round says what passed inside it.
- Not exercised: two real OS users, the systemd units, the bubblewrap launcher (proving under
  it included), the macOS profile on another system version or with the data directory on
  another volume, and the two anti-attach calls (`PR_SET_DUMPABLE`, `PT_DENY_ATTACH`).
