#!/usr/bin/env bash
# Optional credential-injection probe: attach a provider holding a dummy broker
# token, prove the sandbox only sees an opaque placeholder, and prove the proxy
# substitutes the real token only for the policy-approved endpoint.
set -euo pipefail

# shellcheck source=poc/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

TMP_SANDBOX="poc-provider"
PROVIDER="poc-broker"
TYPE="poc-broker"
DUMMY_TOKEN="poc-dummy-broker-token-123"
EXPECTED_HASH="$(printf 'Bearer %s' "$DUMMY_TOKEN" | sha256sum | awk '{print $1}')"
FAIL=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAIL=$((FAIL + 1)); }

wait_sandbox_gone() {
  for _ in $(seq 1 40); do
    "$OS" sandbox get "$TMP_SANDBOX" >/dev/null 2>&1 || return 0
    sleep 0.5
  done
}
cleanup() {
  "$OS" sandbox delete "$TMP_SANDBOX" >/dev/null 2>&1 || true
  wait_sandbox_gone
  "$OS" provider delete "$PROVIDER" >/dev/null 2>&1 || true
  "$OS" profile delete "$TYPE" >/dev/null 2>&1 || true
}
trap cleanup EXIT

"$OS" sandbox delete "$TMP_SANDBOX" >/dev/null 2>&1 || true
wait_sandbox_gone
"$OS" provider delete "$PROVIDER" >/dev/null 2>&1 || true
"$OS" profile delete "$TYPE" >/dev/null 2>&1 || true
"$OS" profile import -f "$POC_DIR/broker-provider-profile.yaml" >/dev/null
BROKER_TOKEN="$DUMMY_TOKEN" "$OS" provider create --name "$PROVIDER" --type "$TYPE" --credential BROKER_TOKEN >/dev/null

python3 - <<'PY' "$POC_DIR/policy-pentester.yaml" /tmp/policy-provider.yaml
import sys
src, dst = sys.argv[1:3]
base = open(src).read()
open(dst, "w").write(base[:base.index("  broker-mcp:")])
PY
"$OS" sandbox create --name "$TMP_SANDBOX" --from "$IMAGE" --policy /tmp/policy-provider.yaml \
  --provider "$PROVIDER" --detach -- sleep infinity >/dev/null

out="$("$OS" sandbox exec -n "$TMP_SANDBOX" --no-tty --no-login-shell -- sh -c 'echo $BROKER_TOKEN' 2>&1)"
echo "sandbox BROKER_TOKEN=$out"
case "$out" in openshell:resolve:env:*) pass "sandbox sees an opaque placeholder, not the token" ;; *) fail "unexpected BROKER_TOKEN value" ;; esac

SCRIPT="$(cat "$POC_DIR/mcp-probe.mjs")"
out="$("$OS" sandbox exec -n "$TMP_SANDBOX" --no-tty --no-login-shell -- node --input-type=module -e "$SCRIPT" allowed 2>&1)"
echo "$out"
case "$out" in *broker_status*read_only*) pass "MCP call with provider placeholder succeeded" ;; *) fail "MCP call with provider placeholder failed" ;; esac

sleep 0.2
if tail -30 "$POC_ROOT/run/fake-broker.log" | grep -q "auth_header_sha256=$EXPECTED_HASH"; then
  pass "fake broker received the resolved dummy token (hash matches)"
else
  fail "fake broker did not receive the resolved dummy token"
fi

echo
if [ "$FAIL" -eq 0 ]; then
  echo "CREDENTIAL INJECTION PROBE: passed"
else
  echo "CREDENTIAL INJECTION PROBE: $FAIL failed"
  exit 1
fi
