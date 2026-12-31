#!/usr/bin/env bash
# Start the production-style Phase-0 OpenShell pilot:
#  - mTLS loopback-only gateway on https://127.0.0.1:17672 (telemetry off)
#  - additive loopback TLS fronts for the real broker and real relay semantics
#  - provider-backed Pentester sandbox (no host bind mounts, no secrets baked in)
set -euo pipefail
# shellcheck source=poc/phase0/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

PILOT_TLS_DIR="$PILOT_ROOT/tls"
PILOT_PKI_DIR="$PILOT_ROOT/pki"
LIVE_RELAY_POLICY="${LIVE_RELAY_POLICY:-$HOME/.orca/bots/ai-assisted-environment-manager/sandbox-pilot/relay/policy.toml}"
LIVE_RELAY_PY="${LIVE_RELAY_PY:-$HOME/.orca/bots/ai-assisted-environment-manager/sandbox-pilot/relay/relay.py}"
LIVE_RELAY_STATE="${LIVE_RELAY_STATE:-$HOME/.local/state/orca-relay}"
LIVE_RELAY_TOKEN_DIR="${LIVE_RELAY_TOKEN_DIR:-$HOME/.local/state/orca-relay}"
PENTESTER_BROKER_TOKEN_FILE="${PENTESTER_BROKER_TOKEN_FILE:-$HOME/.orca/bots/pentester/pi-agent/broker_token}"
PENTESTER_RELAY_TOKEN_FILE="${PENTESTER_RELAY_TOKEN_FILE:-$HOME/.orca/bots/pentester/pi-agent/relay_token}"
PENTESTER_AUTH_FILE="${PENTESTER_AUTH_FILE:-$HOME/.orca/bots/ai-assisted-environment-manager/sandbox-pilot/agent-dirs/pentester/auth.json}"
ASB_HOME_DIR="${ASB_HOME:-$HOME/.local/state/agent-secret-broker}"
ORCA_SHIM="${ORCA_RELAY_ORCA:-$HOME/.config/orca/linux-orca-cli-shim/orca}"

say() { echo "[pilot] $*"; }
die() { echo "[pilot] error: $*" >&2; exit 1; }

[ -x "$OSD" ] || die "missing $OSD; run POC_ROOT=$PILOT_ROOT poc/install-poc.sh first"
[ -x "$OS" ] || die "missing $OS"
[ -f "$PILOT_POLICY" ] || die "missing policy $PILOT_POLICY"
command -v python3 >/dev/null || die "python3 required"
command -v openssl >/dev/null || die "openssl required"
command -v curl >/dev/null || die "curl required"
[ -f "$PENTESTER_BROKER_TOKEN_FILE" ] || die "missing broker token file $PENTESTER_BROKER_TOKEN_FILE"
[ -f "$PENTESTER_RELAY_TOKEN_FILE" ] || die "missing relay token file $PENTESTER_RELAY_TOKEN_FILE"
[ -f "$PENTESTER_AUTH_FILE" ] || die "missing pentester auth file $PENTESTER_AUTH_FILE"
[ -f "$LIVE_RELAY_POLICY" ] || die "missing relay policy $LIVE_RELAY_POLICY"
[ -f "$LIVE_RELAY_PY" ] || die "missing relay.py $LIVE_RELAY_PY"
[ -f "$LIVE_RELAY_STATE/tokens.json" ] || die "missing relay tokens registry $LIVE_RELAY_STATE/tokens.json"

mkdir -p "$PILOT_ROOT"/{bin,lib,etc,state,config,data,run,logs,tls,pki,relay-state,backups}
chmod 700 "$PILOT_ROOT" "$PILOT_TLS_DIR" "$PILOT_PKI_DIR" "$PILOT_ROOT/relay-state" "$PILOT_ROOT/run" "$PILOT_ROOT/state" "$PILOT_ROOT/config" "$PILOT_ROOT/data" "$PILOT_ROOT/logs" "$PILOT_ROOT/backups"

say "1. rootless podman socket"
if ! systemctl --user is-active --quiet podman.socket; then
  systemctl --user start podman.socket
fi
PODMAN_SOCK="/run/user/$(id -u)/podman/podman.sock"
for _ in $(seq 1 20); do [ -S "$PODMAN_SOCK" ] && break; sleep 0.25; done
[ -S "$PODMAN_SOCK" ] || die "$PODMAN_SOCK not present"

say "2. production-style gateway mTLS PKI (keys 0600, dir 0700)"
if [ ! -s "$PILOT_TLS_DIR/jwt/signing.pem" ] || [ ! -s "$PILOT_ROOT/config/openshell/gateways/openshell-pilot/mtls/tls.crt" ]; then
  "$OSD" generate-certs --output-dir "$PILOT_TLS_DIR" --server-san 127.0.0.1 --server-san localhost >/dev/null 2>&1
  chmod 700 "$PILOT_TLS_DIR"
  find "$PILOT_TLS_DIR" -type f -name '*.key' -o -name 'signing.pem' | xargs -r chmod 600
fi
[ -s "$PILOT_TLS_DIR/jwt/signing.pem" ] || die "gateway JWT signing material missing"

say "3. additive front PKI (SAN host.openshell.internal, trusted by gateway additional_ca_bundle)"
if [ ! -s "$PILOT_PKI_DIR/ca.pem" ] || [ ! -s "$PILOT_PKI_DIR/server.pem" ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 60 \
    -keyout "$PILOT_PKI_DIR/ca.key" -out "$PILOT_PKI_DIR/ca.pem" \
    -subj "/CN=openshell-pilot-front-ca" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -addext "subjectKeyIdentifier=hash" >/dev/null 2>&1
  openssl req -new -newkey rsa:2048 -nodes \
    -keyout "$PILOT_PKI_DIR/server.key" -out "$PILOT_PKI_DIR/server.csr" \
    -subj "/CN=host.openshell.internal" >/dev/null 2>&1
  cat > "$PILOT_PKI_DIR/server.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
subjectAltName=DNS:host.openshell.internal,IP:127.0.0.1
EOF
  openssl x509 -req -in "$PILOT_PKI_DIR/server.csr" \
    -CA "$PILOT_PKI_DIR/ca.pem" -CAkey "$PILOT_PKI_DIR/ca.key" -CAcreateserial \
    -days 60 -out "$PILOT_PKI_DIR/server.pem" \
    -extfile "$PILOT_PKI_DIR/server.ext" >/dev/null 2>&1
  chmod 600 "$PILOT_PKI_DIR/ca.key" "$PILOT_PKI_DIR/server.key"
  rm -f "$PILOT_PKI_DIR/server.csr" "$PILOT_PKI_DIR/server.ext"
fi

say "4. render gateway config + preflight"
python3 - "$PHASE0_DIR/gateway.toml.in" "$PILOT_ROOT/etc/gateway.toml" "$PILOT_ROOT" "$(id -u)" <<'PY'
import sys
src, dst, pilot, uid = sys.argv[1:5]
open(dst, "w").write(open(src).read().replace("@PILOT@", pilot).replace("@UID@", uid))
PY
chmod 600 "$PILOT_ROOT/etc/gateway.toml"
"$OSD" config preflight --path "$PILOT_ROOT/etc/gateway.toml"

say "5. harden private key state and check live relay CA"
chmod 700 "$PILOT_ROOT" "$PILOT_ROOT"/{logs,run,pki,tls,etc,state,config,data,backups}
find "$PILOT_ROOT/tls" "$PILOT_ROOT/pki" -type f \( -name '*.key' -o -name 'signing.pem' -o -name 'key-encryption-key.bin' \) \
  -exec chmod 600 {} + 2>/dev/null || true
[ -f "$LIVE_RELAY_CA" ] || die "missing live relay CA $LIVE_RELAY_CA"

say "6. build pilot Pentester image and relay bridge sidecar image if missing"
if [ "${REBUILD_IMAGE:-0}" = "1" ] || ! podman image exists "$PILOT_IMAGE"; then
  "$PHASE0_DIR/build-pilot-image.sh"
fi
if [ "${REBUILD_BRIDGE_IMAGE:-0}" = "1" ] || ! podman image exists "$RELAY_BRIDGE_IMAGE"; then
  "$PHASE0_DIR/build-relay-bridge-image.sh"
fi

say "7. install + start systemd user units (broker front, live-relay bridge sidecar)"
# Migrate from older pidfile supervision if present.
for name in gateway relay-front broker-front relay-backend; do
  pidfile="$PILOT_ROOT/run/$name.pid"
  [ -f "$pidfile" ] || continue
  pid="$(cat "$pidfile" 2>/dev/null || true)"
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    echo "stopping legacy pidfile process $name (pid $pid)"
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || break; sleep 0.2; done
  fi
  rm -f "$pidfile"
done
"$PHASE0_DIR/install-units.sh"
pilot_systemctl restart openshell-pilot-broker-front.service openshell-pilot-relay-bridge.service
wait_port() {
  local port="$1" unit="$2"
  for _ in $(seq 1 80); do
    ss -ltn 2>/dev/null | grep -q "127.0.0.1:$port " && return 0
    sleep 0.25
  done
  pilot_systemctl status "$unit" --no-pager >&2 || true
  journalctl --user -u "$unit" -n 40 --no-pager >&2 2>/dev/null || true
  die "$unit did not listen on 127.0.0.1:$port"
}
wait_port "$BROKER_FRONT_PORT" openshell-pilot-broker-front.service
wait_port "$RELAY_FRONT_PORT" openshell-pilot-relay-bridge.service

say "8. start mTLS gateway unit (loopback 127.0.0.1:17672, telemetry off)"
if pilot_systemctl is-active --quiet openshell-pilot-gateway.service; then
  echo "gateway unit already running"
else
  pilot_systemctl start openshell-pilot-gateway.service
fi

for _ in $(seq 1 60); do
  curl -s -o /dev/null --max-time 1 \
    --cacert "$PILOT_TLS_DIR/ca.crt" --cert "$PILOT_TLS_DIR/client/tls.crt" --key "$PILOT_TLS_DIR/client/tls.key" \
    "$PILOT_ENDPOINT/" && break
  sleep 0.25
done
curl -s -o /dev/null --max-time 2 \
  --cacert "$PILOT_TLS_DIR/ca.crt" --cert "$PILOT_TLS_DIR/client/tls.crt" --key "$PILOT_TLS_DIR/client/tls.key" \
  "$PILOT_ENDPOINT/" || {
    pilot_systemctl status openshell-pilot-gateway.service --no-pager >&2 || true
    journalctl --user -u openshell-pilot-gateway.service -n 60 --no-pager >&2 2>/dev/null || true
    die "mTLS gateway did not listen"
  }

if ! "$OS" gateway list 2>/dev/null | grep -q "$PILOT_GATEWAY_NAME"; then
  "$OS" gateway add "$PILOT_ENDPOINT" --local --name "$PILOT_GATEWAY_NAME"
fi
"$OS" gateway select "$PILOT_GATEWAY_NAME" >/dev/null 2>&1 || true
"$OS" status | sed -n '1,8p'

say "9. import provider profiles + store per-bot tokens as provider credentials"
profile_present() { "$OS" profile list 2>/dev/null | awk 'NR>1 {print $1}' | grep -qx "$1"; }
provider_present() { "$OS" provider get "$1" >/dev/null 2>&1; }
if profile_present "$PILOT_PROVIDER_BROKER"; then
  echo "profile already registered: $PILOT_PROVIDER_BROKER"
else
  "$OS" profile import -f "$REPO_ROOT/policies/providers/pentester-broker.yaml" >/dev/null
fi
if profile_present "$PILOT_PROVIDER_RELAY"; then
  echo "profile already registered: $PILOT_PROVIDER_RELAY"
else
  "$OS" profile import -f "$REPO_ROOT/policies/providers/pentester-relay.yaml" >/dev/null
fi
if provider_present "$PILOT_PROVIDER_BROKER"; then
  BROKER_TOKEN="$(cat "$PENTESTER_BROKER_TOKEN_FILE")" "$OS" provider update "$PILOT_PROVIDER_BROKER" --credential BROKER_TOKEN >/dev/null
else
  BROKER_TOKEN="$(cat "$PENTESTER_BROKER_TOKEN_FILE")" "$OS" provider create --name "$PILOT_PROVIDER_BROKER" --type "$PILOT_PROVIDER_BROKER" --credential BROKER_TOKEN >/dev/null
fi
if provider_present "$PILOT_PROVIDER_RELAY"; then
  ORCA_RELAY_TOKEN="$(cat "$PENTESTER_RELAY_TOKEN_FILE")" "$OS" provider update "$PILOT_PROVIDER_RELAY" --credential ORCA_RELAY_TOKEN >/dev/null
else
  ORCA_RELAY_TOKEN="$(cat "$PENTESTER_RELAY_TOKEN_FILE")" "$OS" provider create --name "$PILOT_PROVIDER_RELAY" --type "$PILOT_PROVIDER_RELAY" --credential ORCA_RELAY_TOKEN >/dev/null
fi
if profile_present "$PILOT_PROVIDER_MODEL"; then
  echo "profile already registered: $PILOT_PROVIDER_MODEL"
else
  "$OS" profile import -f "$REPO_ROOT/policies/providers/pentester-model.yaml" >/dev/null
fi
MODEL_KEY="$(python3 - "$PENTESTER_AUTH_FILE" <<'PYAUTH'
import json, sys
try:
    doc = json.load(open(sys.argv[1]))
except Exception:
    raise SystemExit(1)
entry = doc.get("opencode-go") or {}
value = entry.get("key") or entry.get("api_key")
if not isinstance(value, str) or not value:
    raise SystemExit(1)
sys.stdout.write(value)
PYAUTH
)" || die "could not read opencode-go api key from $PENTESTER_AUTH_FILE"
if provider_present "$PILOT_PROVIDER_MODEL"; then
  OPENCODE_API_KEY="$MODEL_KEY" "$OS" provider update "$PILOT_PROVIDER_MODEL" --credential OPENCODE_API_KEY >/dev/null
else
  OPENCODE_API_KEY="$MODEL_KEY" "$OS" provider create --name "$PILOT_PROVIDER_MODEL" --type "$PILOT_PROVIDER_MODEL" --credential OPENCODE_API_KEY >/dev/null
fi
unset MODEL_KEY
echo "provider credentials stored (values not printed)"

say "10. create production-named Pentester sandbox (limits: 1 cpu, 1G, pids=128)"
if [ "${RECREATE:-0}" = "1" ] && "$OS" sandbox get "$PILOT_SANDBOX" >/dev/null 2>&1; then
  "$OS" sandbox delete "$PILOT_SANDBOX" >/dev/null 2>&1 || true
  for _ in $(seq 1 40); do "$OS" sandbox get "$PILOT_SANDBOX" >/dev/null 2>&1 || break; sleep 0.5; done
fi
if "$OS" sandbox get "$PILOT_SANDBOX" >/dev/null 2>&1; then
  echo "sandbox $PILOT_SANDBOX already exists"
else
  "$OS" sandbox create --name "$PILOT_SANDBOX" \
    --from "$PILOT_IMAGE" \
    --policy "$PILOT_POLICY" \
    --provider "$PILOT_PROVIDER_BROKER" --provider "$PILOT_PROVIDER_RELAY" --provider "$PILOT_PROVIDER_MODEL" \
    --cpu 1 --memory 1G \
    --label bot=pentester --label phase=phase0-side-by-side \
    --annotation "policy-file=$PILOT_POLICY" \
    --detach -- sh -c 'mkdir -p /sandbox/sessions /sandbox/memory && exec sleep infinity'
fi

echo
echo "Pilot is up (mTLS loopback 127.0.0.1:17672, sandbox=$PILOT_SANDBOX)."
echo "  state: $PILOT_ROOT"
echo "  stop:  $PHASE0_DIR/stop-pilot.sh (add --purge to remove $PILOT_ROOT and its Podman objects)"
