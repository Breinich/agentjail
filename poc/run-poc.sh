#!/usr/bin/env bash
# Start the OpenShell POC: rootless podman socket, POC TLS/JWT material, fake
# broker TLS stand-in, openshelld gateway, and one stand-in Pentester sandbox.
set -euo pipefail

# shellcheck source=poc/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

[ -x "$OSD" ] || { echo "error: run poc/install-poc.sh first" >&2; exit 1; }

echo "== 1. rootless podman socket"
if ! systemctl --user is-active --quiet podman.socket; then
  systemctl --user start podman.socket
  echo "started podman.socket (user)"
else
  echo "podman.socket already active"
fi
PODMAN_SOCK="/run/user/$(id -u)/podman/podman.sock"
for _ in $(seq 1 20); do [ -S "$PODMAN_SOCK" ] && break; sleep 0.25; done
[ -S "$PODMAN_SOCK" ] || { echo "error: $PODMAN_SOCK not present" >&2; exit 1; }

echo "== 2. POC PKI for the fake broker TLS stand-in"
mkdir -p "$POC_ROOT/pki"
if [ ! -s "$POC_ROOT/pki/ca.pem" ] || [ ! -s "$POC_ROOT/pki/server.pem" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -keyout "$POC_ROOT/pki/ca.key" -out "$POC_ROOT/pki/ca.pem" \
    -subj "/CN=openshell-poc-ca" >/dev/null 2>&1
  openssl req -new -newkey rsa:2048 -nodes \
    -keyout "$POC_ROOT/pki/server.key" -out "$POC_ROOT/pki/server.csr" \
    -subj "/CN=host.openshell.internal" >/dev/null 2>&1
  cat > "$POC_ROOT/pki/server.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:host.openshell.internal,IP:127.0.0.1
EOF
  openssl x509 -req -in "$POC_ROOT/pki/server.csr" \
    -CA "$POC_ROOT/pki/ca.pem" -CAkey "$POC_ROOT/pki/ca.key" -CAcreateserial \
    -days 30 -out "$POC_ROOT/pki/server.pem" \
    -extfile "$POC_ROOT/pki/server.ext" >/dev/null 2>&1
  chmod 600 "$POC_ROOT/pki/ca.key" "$POC_ROOT/pki/server.key"
  rm -f "$POC_ROOT/pki/server.csr" "$POC_ROOT/pki/server.ext"
  echo "generated POC CA and server cert for host.openshell.internal"
else
  echo "POC PKI already present"
fi

echo "== 3. gateway TLS/JWT keys (JWT is required for sandbox launch signing)"
mkdir -p "$POC_ROOT/tls"
if [ ! -s "$POC_ROOT/tls/jwt/signing.pem" ]; then
  "$OSD" generate-certs --output-dir "$POC_ROOT/tls" \
    --server-san 127.0.0.1 --server-san localhost >/dev/null 2>&1
  echo "generated gateway PKI under $POC_ROOT/tls"
else
  echo "gateway PKI already present"
fi

echo "== 4. render gateway config"
mkdir -p "$POC_ROOT/etc"
python3 - "$POC_DIR/gateway.toml.in" "$POC_ROOT/etc/gateway.toml" "$POC_ROOT" "$(id -u)" <<'PY'
import sys
src, dst, poc, uid = sys.argv[1:5]
text = open(src).read().replace("@POC@", poc).replace("@UID@", uid)
open(dst, "w").write(text)
PY
"$OSD" config preflight --path "$POC_ROOT/etc/gateway.toml"

echo "== 5. fake broker TLS stand-in on 127.0.0.1:$FAKE_BROKER_PORT"
mkdir -p "$POC_ROOT/run"
if [ -f "$POC_ROOT/run/fake-broker.pid" ] && kill -0 "$(cat "$POC_ROOT/run/fake-broker.pid")" 2>/dev/null; then
  echo "fake broker already running (pid $(cat "$POC_ROOT/run/fake-broker.pid"))"
else
  nohup python3 "$POC_DIR/fake-broker-tls.py" \
    --cert "$POC_ROOT/pki/server.pem" --key "$POC_ROOT/pki/server.key" \
    --bind 127.0.0.1 --port "$FAKE_BROKER_PORT" --log-auth \
    > "$POC_ROOT/run/fake-broker.log" 2>&1 &
  echo $! > "$POC_ROOT/run/fake-broker.pid"
  sleep 0.5
  echo "started fake broker (pid $(cat "$POC_ROOT/run/fake-broker.pid"))"
fi

echo "== 6. openshelld gateway"
if [ -f "$POC_ROOT/run/gateway.pid" ] && kill -0 "$(cat "$POC_ROOT/run/gateway.pid")" 2>/dev/null; then
  echo "gateway already running (pid $(cat "$POC_ROOT/run/gateway.pid"))"
else
  nohup "$OSD" --config "$POC_ROOT/etc/gateway.toml" \
    --db-url "sqlite:$POC_ROOT/state/openshell.db" \
    >> "$POC_ROOT/run/gateway.log" 2>&1 &
  echo $! > "$POC_ROOT/run/gateway.pid"
  echo "started openshelld (pid $(cat "$POC_ROOT/run/gateway.pid"))"
fi

for _ in $(seq 1 40); do
  curl -s -o /dev/null --max-time 1 "$GATEWAY_ENDPOINT/" && break
  sleep 0.25
done
curl -s -o /dev/null --max-time 1 "$GATEWAY_ENDPOINT/" || {
  echo "error: gateway did not listen on $GATEWAY_ENDPOINT" >&2
  tail -40 "$POC_ROOT/run/gateway.log" >&2 || true
  exit 1
}

if ! "$OS" gateway list 2>/dev/null | grep -q "$GATEWAY_NAME"; then
  "$OS" gateway add "$GATEWAY_ENDPOINT" --local --name "$GATEWAY_NAME"
fi

echo "== 7. stand-in Pentester sandbox ($SANDBOX from $IMAGE)"
if "$OS" sandbox get "$SANDBOX" >/dev/null 2>&1; then
  echo "sandbox $SANDBOX already exists"
else
  "$OS" sandbox create --name "$SANDBOX" --from "$IMAGE" \
    --policy "$POC_DIR/policy-pentester.yaml" \
    --detach -- sleep infinity
fi

echo "== 8. workspace marker upload"
mkdir -p "$POC_ROOT/workspace"
printf 'openshell-poc intended-workspace marker %s\n' "$(date -u +%FT%TZ)" \
  > "$POC_ROOT/workspace/poc-notes.txt"
"$OS" sandbox upload "$SANDBOX" "$POC_ROOT/workspace/poc-notes.txt" \
  /work/poc-notes.txt --no-git-ignore >/dev/null

echo
echo "POC is up."
echo "  gateway:  $GATEWAY_ENDPOINT (name $GATEWAY_NAME)"
echo "  sandbox:  $SANDBOX"
echo "  allowed:  $POC_DIR/probe-allowed.sh"
echo "  denied:   $POC_DIR/probe-denied.sh"
echo "  stop:     $POC_DIR/stop-poc.sh"
