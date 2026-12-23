#!/usr/bin/env bash
# Generate a local CA, the control-plane server cert (8091 mTLS), and a node
# client cert whose CN equals the full-length node_id
# (`node-ed25519-pubkey-` + 64 hex = 84 chars).
#
# Issuance is performed by the `xmatr-certgen` binary (rcgen), NOT the openssl
# CLI: X.520 caps ub-common-name at 64 characters and openssl enforces that
# limit, so it cannot issue a cert whose CN is a real node_id. rcgen writes
# the CN at any length and the control plane (rustls/x509-parser) reads it
# back, so the produced node cert is accepted by NODE_REGISTER (B1: CN ==
# node_id). A fresh node identity is generated and written to
# `$OUT/node-identity.key` (PKCS#8 DER) unless --node-id is supplied.
#
# Usage:
#   ./scripts/gen_certs.sh [OUT_DIR] [NODE_ID]
#
# Dev/smoke only: do not use this CA in production. Leaf certs are issued with
# basicConstraints=critical,CA:FALSE, the appropriate EKU, and a random serial.
set -euo pipefail

OUT="${1:-certs}"
NODE_ID_ARG="${2:-}"

# Resolve the repo root from this script's location so `cargo` finds the
# workspace regardless of where the script is invoked from.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

mkdir -p "$OUT"
OUT_ABS="$(cd "$OUT" && pwd)"

if ! command -v cargo >/dev/null 2>&1; then
  echo "error: 'cargo' not found on PATH" >&2
  echo "  xmatr-certgen (which issues the node cert with an 84-char CN) is a" >&2
  echo "  Rust binary in this repo. Install the Rust toolchain" >&2
  echo "  (rust-toolchain.toml pins 1.89), then re-run this script." >&2
  exit 1
fi

CERTGEN_ARGS=("$OUT_ABS")
if [ -n "$NODE_ID_ARG" ]; then
  CERTGEN_ARGS+=("--node-id" "$NODE_ID_ARG")
fi

cd "$REPO_ROOT"
cargo run --quiet -p xmatr-certgen -- "${CERTGEN_ARGS[@]}"

# --- permissions ------------------------------------------------------------
# The api container runs as non-root uid 10001 (see Dockerfile). server.key is
# bind-mounted into the container, so it must be readable by uid 10001 without
# being world-readable (never 0644): group 10001 + mode 0640. ca.key,
# node.key and node-identity.key are never mounted into the control plane; lock
# them to 0600.
#
# Fail loud on chgrp: a regular Linux user leaves server.key at <caller>:1000
# 0640, which uid 10001 in the container CANNOT read. Do NOT fall back to 0644.
if ! chgrp 10001 "$OUT_ABS/server.key" 2>/dev/null; then
  echo "error: cannot assign group 10001 to $OUT_ABS/server.key" >&2
  echo "  The api container runs as uid 10001 and reads the bind-mounted" >&2
  echo "  server.key at 0640, group 10001. It must NOT be 0644 (world-readable)." >&2
  echo "  Fix (pick one), then re-run:" >&2
  echo "    sudo $0" >&2
  echo "    sudo groupadd -g 10001 xmatr        # Linux" >&2
  echo "    sudo dscl . -create /Groups/xmatr gid 10001   # macOS" >&2
  exit 1
fi
chmod 0640 "$OUT_ABS/server.key"
chmod 0600 "$OUT_ABS/ca.key" "$OUT_ABS/node.key" 2>/dev/null || true
[ -f "$OUT_ABS/node-identity.key" ] && chmod 0600 "$OUT_ABS/node-identity.key" || true

echo
echo "done. Configure XMATR_CA_CERT=$OUT_ABS/ca.crt XMATR_SERVER_CERT=$OUT_ABS/server.crt XMATR_SERVER_KEY=$OUT_ABS/server.key"
