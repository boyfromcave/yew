#!/bin/sh
# Example launcher for `yewd -yugenwrap=<this file>` on macOS (sandbox-exec).
# yewd appends the engine's command line: "$@" is `yewd-yugen -datadir=<dir> ... <method> <params>`.
# sandbox-exec execs the engine in place and passes the inherited descriptors 3 and 4 through.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DATADIR="$HOME/Library/Application Support/Yewd/yugen"   # <datadir>/<net>/yugen
# the profile matches real paths only (no symbolic link in them)
DATADIR=$(cd "$DATADIR" && pwd -P)
REALHOME=$(cd "$HOME" && pwd -P)
exec /usr/bin/sandbox-exec -D "DATADIR=$DATADIR" -D "HOME=$REALHOME" -f "$HERE/yewd-yugen.sb" "$@"
