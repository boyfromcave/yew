#!/bin/sh
# Example launcher for `yewd -yugenwrap=<this file>` on Linux (bubblewrap).
# yewd appends the engine's command line: "$@" is `yewd-yugen -datadir=<dir> ... <method> <params>`.
# The engine sees the system's programs and libraries read-only, the few files of /etc name
# resolution needs, its own data directory read-write, and the network (the mailbox hosts).
# Nothing else of the machine is in its mount namespace: not the façade's other files (its
# records among them), not the signer's socket directory, not the node's directory. It needs
# neither the node's cookie nor a route to the node: its node calls go through yewd on the
# inherited descriptor 4. bwrap execs the engine in place and passes the inherited
# descriptors 3 (viewing keys) and 4 (relay) through. With `yewd -signer=<socket>` a launcher
# is required (the guide, step 6).
#
# What this launcher does not close: the network namespace is the host's (--share-net: the
# mailbox hosts are reached over it, so --unshare-net is not possible), and with it every
# TCP port of this machine and every *abstract* Unix socket (names that are not files, which
# a mount namespace does not hide: some session buses and agents listen on one). A network
# namespace of its own with a route to the two hosts only is the operator's to build
# (slirp4netns, a veth pair with a packet filter); it is not shipped here.
# Not run by the project's tests: send a test-network payment through it before relying on it.
set -eu
# <datadir>/<net>/yugen. <net> is empty on mainnet (/var/lib/yewd/yugen), "testnet-yb-fast"
# on the test network, "regtest" on regtest.
DATADIR=/var/lib/yewd/yugen
exec bwrap \
    --unshare-all --share-net --die-with-parent --new-session \
    --ro-bind /usr /usr \
    --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
    --ro-bind-try /etc/resolv.conf /etc/resolv.conf \
    --ro-bind-try /etc/hosts /etc/hosts \
    --ro-bind-try /etc/nsswitch.conf /etc/nsswitch.conf \
    --ro-bind-try /etc/ld.so.cache /etc/ld.so.cache \
    --ro-bind-try /etc/ssl/certs /etc/ssl/certs \
    --proc /proc --dev /dev --tmpfs /tmp \
    --bind "$DATADIR" "$DATADIR" \
    -- "$@"
