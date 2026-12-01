#!/bin/sh
# Example launcher for `yewd -yugenwrap=<this file>` on macOS (sandbox-exec). yewd applies the
# same profile by itself on macOS (-yugensandbox, default on); a launcher of this shape is for
# an operator who wants to change it.
# yewd appends the engine's command line: "$@" is `yewd-yugen -datadir=<dir> ... <method> <params>`.
# sandbox-exec execs the engine in place and passes the inherited descriptors 3 and 4 through.
# The engine's directory is the one its command line names (-datadir=), or YEWD_YUGEN_DATADIR.
# The TCP destinations the engine may connect to (the two mailbox hosts) are named in
# YEWD_YUGEN_TCP0 .. YEWD_YUGEN_TCP3, each "localhost:<port>" or "*:<port>"; YEWD_YUGEN_DNS=1
# when a host is given by name. With none set the engine has no network. (yewd passes the
# YEWD_YUGEN_ variables of its own environment to the launcher, and little else.)
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ENGINE=$1
DATADIR=${YEWD_YUGEN_DATADIR:-}
if [ -z "$DATADIR" ]; then
  for a in "$@"; do
    case "$a" in -datadir=*) DATADIR=${a#-datadir=}; break ;; esac
  done
fi
[ -n "$DATADIR" ] || { echo "yewd-yugen-sandbox: no -datadir= on the engine's command line" >&2; exit 1; }
mkdir -p "$DATADIR"
# The profile matches real paths only: no symbolic link in them, and no /System/Volumes/Data
# prefix (name the directory without it; yewd's built-in sandbox asks the kernel instead).
DATADIR=$(cd "$DATADIR" && pwd -P)
ENGINE=$(cd "$(dirname "$ENGINE")" && pwd -P)/$(basename "$ENGINE")
shift
set -- "$ENGINE" "$@"
ARGS=""
for i in 0 1 2 3; do
  eval "v=\${YEWD_YUGEN_TCP$i:-}"
  [ -z "$v" ] || ARGS="$ARGS -D TCP$i=$v"
done
[ -z "${YEWD_YUGEN_DNS:-}" ] || ARGS="$ARGS -D DNS=1"
# shellcheck disable=SC2086
exec /usr/bin/sandbox-exec -D "DATADIR=$DATADIR" -D "ENGINE=$ENGINE" $ARGS \
  -f "$HERE/yewd-yugen.sb" "$@"
