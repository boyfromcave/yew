#!/bin/sh
# Example launcher for `yewd -yugenwrap=<this file>` on Linux (bubblewrap).
# yewd appends the engine's command line: "$@" is `yewd-yugen -datadir=<dir> ... <method> <params>`.
# The engine sees the system read-only, its own data directory read-write, the node's cookie
# file, and the network (the node's RPC, the mailbox hosts). Nothing else of the machine is in
# its mount namespace: not the façade's other files (its record of queued payments among
# them), not the signer's socket directory, so it cannot connect to the signer by path. bwrap
# execs the engine in place and passes the inherited descriptors 3 (viewing keys) and 4
# (relay) through. With `yewd -signer=<socket>` a launcher is required (the guide, step 6).
# Not run by the project's tests: send a test-network payment through it before relying on it.
set -eu
# <datadir>/<net>/yugen. <net> is empty on mainnet (/var/lib/yewd/yugen), "testnet-yb-fast"
# on the test network, "regtest" on regtest.
DATADIR=/var/lib/yewd/yugen
COOKIE=/var/lib/koganyd/.cookie           # the node's RPC cookie file
exec bwrap \
    --unshare-all --share-net --die-with-parent --new-session \
    --ro-bind /usr /usr --ro-bind /etc /etc \
    --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
    --proc /proc --dev /dev --tmpfs /tmp \
    --bind "$DATADIR" "$DATADIR" \
    --ro-bind "$COOKIE" "$COOKIE" \
    -- "$@"
