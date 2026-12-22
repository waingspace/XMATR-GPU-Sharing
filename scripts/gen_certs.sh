#!/usr/bin/env bash
# Generate a local CA, the control-plane server cert (8091 mTLS), and a sample
# node client cert for development. All *leaf* certs are issued with
# basicConstraints=critical,CA:FALSE and a random serial number (S6).
#
# TODO(WP-6): production node-cert issuance must run through the real CA with
# CA:FALSE enforced, random 128-bit serials, and the node's ed25519 public key
# embedded in the cert CN (== node_id). This dev script is a stand-in
# for local smoke tests only; do not use its CA in production.
set -euo pipefail

OUT="${1:-certs}"
mkdir -p "$OUT"
TMP="$OUT/.gen$$.tmp"
mkdir -p "$TMP"
trap 'rm -rf "$TMP"' EXIT

# Random 64-bit serial (hex) for each issued leaf cert (S6).
random_serial() { printf '0x%s' "$(openssl rand -hex 8)"; }

# --- CA ---
if [ ! -f "$OUT/ca.key" ]; then
  openssl genrsa -out "$OUT/ca.key" 2048
  cat > "$TMP/ca.cnf" <<'EOF'
[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
string_mask = utf8only
[dn]
CN = XMATR Dev CA
[v3_ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
EOF
  openssl req -x509 -new -nodes -key "$OUT/ca.key" -sha256 -days 3650 \
    -config "$TMP/ca.cnf" -out "$OUT/ca.crt"
  echo "wrote $OUT/ca.key $OUT/ca.crt"
else
  echo "reusing existing $OUT/ca.key"
fi

# --- server cert (8091 listener) ---
openssl genrsa -out "$OUT/server.key" 2048
cat > "$TMP/server.cnf" <<'EOF'
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
string_mask = utf8only
[dn]
CN = xmatr-control
[v3_req]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1, DNS:localhost
EOF
openssl req -new -key "$OUT/server.key" -config "$TMP/server.cnf" -out "$TMP/server.csr"
openssl x509 -req -in "$TMP/server.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" \
  -set_serial "$(random_serial)" -out "$OUT/server.crt" -days 825 -sha256 \
  -extfile "$TMP/server.cnf" -extensions v3_req
echo "wrote $OUT/server.key $OUT/server.crt"

# --- sample node client cert (CN must equal node_id in real deployments) ---
# NOTE on CN length: a real node_id is `node-ed25519-pubkey-` + 64 hex chars
# (84 chars), which exceeds X.520's 64-char ub-common-name upper bound. The
# rustls/rcgen stack parses such CNs fine, but the openssl CLI enforces the
# limit and refuses to issue one. The sample below uses a short placeholder;
# production node cert issuance with the full-length node_id CN is handled by
# the WP-6 signing flow (TODO(WP-6)). Pass a custom CN ($2) of <=64 chars here.
NODE_ID="${2:-node-ed25519-pubkey-dev-sample-0001}"
openssl genrsa -out "$OUT/node.key" 2048
cat > "$TMP/node.cnf" <<EOF
[req]
distinguished_name = dn
req_extensions = v3_req
prompt = no
string_mask = utf8only
[dn]
CN = $NODE_ID
[v3_req]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
EOF
openssl req -new -key "$OUT/node.key" -config "$TMP/node.cnf" -out "$TMP/node.csr"
openssl x509 -req -in "$TMP/node.csr" -CA "$OUT/ca.crt" -CAkey "$OUT/ca.key" \
  -set_serial "$(random_serial)" -out "$OUT/node.crt" -days 825 -sha256 \
  -extfile "$TMP/node.cnf" -extensions v3_req
echo "wrote $OUT/node.key $OUT/node.crt (CN=$NODE_ID)"

# --- permissions ------------------------------------------------------------
# The api container runs as non-root uid 10001 (see Dockerfile). server.key is
# bind-mounted into the container, so it must be readable by uid 10001 without
# being world-readable (never 0644): group 10001 + mode 0640. ca.key and
# node.key are never mounted into the control plane (compose binds only
# ca.crt / server.crt / server.key); lock them to 0600.
#
# Fail loud on chgrp: a regular Linux user leaves server.key at <caller>:1000
# 0640, which uid 10001 in the container CANNOT read. Do NOT fall back to 0644.
if ! chgrp 10001 "$OUT/server.key" 2>/dev/null; then
  echo "error: cannot assign group 10001 to $OUT/server.key" >&2
  echo "  The api container runs as uid 10001 and reads the bind-mounted" >&2
  echo "  server.key at 0640, group 10001. It must NOT be 0644 (world-readable)." >&2
  echo "  Fix (pick one), then re-run:" >&2
  echo "    sudo $0" >&2
  echo "    sudo groupadd -g 10001 xmatr        # Linux" >&2
  echo "    sudo dscl . -create /Groups/xmatr gid 10001   # macOS" >&2
  exit 1
fi
chmod 0640 "$OUT/server.key"
chmod 0600 "$OUT/ca.key" "$OUT/node.key"

echo
echo "done. Configure XMATR_CA_CERT=$OUT/ca.crt XMATR_SERVER_CERT=$OUT/server.crt XMATR_SERVER_KEY=$OUT/server.key"
