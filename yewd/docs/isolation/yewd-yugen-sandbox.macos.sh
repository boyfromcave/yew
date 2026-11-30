#!/bin/sh
# Example launcher for `yewd -yugenwrap=<this file>` on macOS (sandbox-exec). yewd applies the
# same profile by itself on macOS (-yugensandbox, default on); a launcher of this shape is for
# an operator who wants to change it.
# yewd appends the engine's command line: "$@" is `yewd-yugen -datadir=<dir> ... <method> <params>`.
# sandbox-exec execs the engine in place and passes the inherited descriptors 3 and 4 through.
# The engine's directory is the one its command line names (-datadir=), or YEWD_YUGEN_DATADIR.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
DATADIR=${YEWD_YUGEN_DATADIR:-}
if [ -z "$DATADIR" ]; then
  for a in "$@"; do
    case "$a" in -datadir=*) DATADIR=${a#-datadir=}; break ;; esac
  done
fi
[ -n "$DATADIR" ] || { echo "yewd-yugen-sandbox: no -datadir= on the engine's command line" >&2; exit 1; }
mkdir -p "$DATADIR"
# the profile matches real paths only (no symbolic link in them)
DATADIR=$(cd "$DATADIR" && pwd -P)
REALHOME=$(cd "$HOME" && pwd -P)
NETDIR=$(dirname "$DATADIR")
exec /usr/bin/sandbox-exec -D "DATADIR=$DATADIR" -D "NETDIR=$NETDIR" -D "HOME=$REALHOME" \
  -f "$HERE/yewd-yugen.sb" "$@"
