#!/bin/sh
# Example launcher for `yewd -yugenwrap=<this file>` on Linux (bubblewrap).
# yewd appends the engine's command line: "$@" is `yewd-yugen -datadir=<dir> ... <method> <params>`.
# The engine sees the system read-only, its own data directory read-write, the node's cookie
# file, and the network (the node's RPC, the mailbox hosts). bwrap execs the engine in place and
# passes the inherited descriptors 3 (viewing keys) and 4 (relay) through.
# Not run by the project's tests: send a test-network payment through it before relying on it.
set -eu
DATADIR=/var/lib/yewd/main/yugen          # <datadir>/<net>/yugen
COOKIE=/var/lib/koganyd/.cookie           # the node's RPC cookie file
exec bwrap \
    --unshare-all --share-net --die-with-parent --new-session \
    --ro-bind /usr /usr --ro-bind /etc /etc \
    --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
    --proc /proc --dev /dev --tmpfs /tmp \
    --bind "$DATADIR" "$DATADIR" \
    --ro-bind "$COOKIE" "$COOKIE" \
    -- "$@"
