#!/usr/bin/env bash
# Copyright (c) 2026 The Ycash developers
# Distributed under the MIT software license, see the accompanying
# file LICENSE or https://www.opensource.org/licenses/mit-license.php .
#
# The key layer of yew-core (`default-features = false`: keys, params, pq, script, shielded_keys)
# must build on its own and must not link a network, store, prover or bridge crate: offline tools
# (the paper wallet) depend on exactly that. Clippy with -D warnings, the key modules' unit tests,
# then the dependency graph against a deny list.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$here"
cargo clippy -p yew-core --no-default-features --lib --locked -- -D warnings
cargo test -p yew-core --no-default-features --lib --locked
graph="$(cargo tree -p yew-core --no-default-features -e normal --prefix none --locked | awk '{print $1}' | sort -u)"
deny='^(tokio|tokio-rustls|tonic|tonic-prost|tonic-web-wasm-client|prost|hyper|hyper-util|h2|http|rustls|ring|mio|socket2|reqwest|webpki-roots|rusqlite|libsqlite3-sys|zcash_client_backend|zcash_client_sqlite|zcash_proofs|x402-ycash-light|flutter_rust_bridge|web-sys|js-sys|wasm-bindgen)$'
bad="$(printf '%s\n' "$graph" | grep -E "$deny" || true)"
if [[ -n "$bad" ]]; then
  echo "check-keys-only: the key layer links crates it must not:" >&2
  printf '  %s\n' $bad >&2
  exit 1
fi
echo "check-keys-only: ok ($(printf '%s\n' "$graph" | wc -l | tr -d ' ') crates, none on the deny list)"
