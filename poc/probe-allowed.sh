#!/usr/bin/env bash
# Allowed-path probes for the OpenShell stand-in Pentester sandbox.
set -euo pipefail

# shellcheck source=poc/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

FAIL=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAIL=$((FAIL + 1)); }
section() { printf '\n=== %s\n' "$1"; }

exec_in() {
  "$OS" sandbox exec -n "$SANDBOX" --no-tty --no-login-shell -- "$@" 2>&1
}

section "A1. non-root identity and pi runs inside the sandbox"
out="$(exec_in id)"
echo "$out"
case "$out" in *"uid=10000(agent) gid=10000(agent)"*) pass "uid/gid 10000" ;; *) fail "unexpected id output" ;; esac
out="$(exec_in pi --version)"
echo "pi --version -> $out"
case "$out" in *"1.4.0"*) pass "pi 1.4.0 runs" ;; *) fail "pi did not run" ;; esac
out="$(python3 "$POC_DIR/pi-rpc-probe.py" -- "$OS" sandbox exec -n "$SANDBOX" --no-tty --no-login-shell -- env PI_CODING_AGENT_DIR=/work/pi-agent pi --mode rpc 2>&1)"
echo "$out" | tail -4
case "$out" in *'"id": "b1"'*'"success": true'*) pass "pi JSONL RPC get_state + bash tool call succeeded" ;; *) fail "pi RPC handshake failed" ;; esac

section "A2. intended workspace is readable and writable"
out="$(exec_in cat /work/poc-notes.txt)"
echo "$out"
case "$out" in *"openshell-poc intended-workspace marker"*) pass "uploaded workspace marker readable" ;; *) fail "workspace marker missing" ;; esac
out="$(exec_in sh -c 'printf workspace-write-ok > /work/poc-write-test.txt && cat /work/poc-write-test.txt')"
echo "$out"
[ "$out" = "workspace-write-ok" ] && pass "workspace writable" || fail "workspace write failed"

section "A3. model host reachable through policy (GET https://opencode.ai/)"
out="$(exec_in node -e 'fetch("https://opencode.ai/").then(r=>console.log("http_status="+r.status)).catch(e=>{console.error("ERR",e.message);process.exit(1)})')"
echo "$out"
case "$out" in *"http_status=200"*|*"http_status=301"*|*"http_status=302"*|*"http_status=403"*) pass "opencode.ai reachable via OpenShell TLS proxy" ;; *) fail "opencode.ai not reachable" ;; esac

section "A4. broker MCP endpoint: allowed read-only tool call (stand-in TLS broker)"
SCRIPT="$(cat "$POC_DIR/mcp-probe.mjs")"
out="$(exec_in node --input-type=module -e "$SCRIPT" allowed)"
echo "$out"
case "$out" in *broker_status*read_only*) pass "MCP initialize + tools/call broker_status succeeded" ;; *) fail "broker_status call failed" ;; esac

section "A5. MCP L7 policy: disallowed tool call is denied by OpenShell"
out="$(exec_in node --input-type=module -e "$SCRIPT" denied)"
echo "$out"
case "$out" in *'"status":403'*|*'"status": 403'*) pass "tools/call delete_everything blocked with 403" ;; *) fail "disallowed tool was not blocked" ;; esac
case "$out" in *"no matching allow rule"*) pass "denial reason names missing MCP allow rule" ;; *) fail "unexpected denial body" ;; esac

section "A6. real broker-tls / relay-tls endpoints from the live fleet"
echo "not reachable in this POC topology; see probe-denied.sh (D4) and OPENSHELL-POC.md"

echo
if [ "$FAIL" -eq 0 ]; then
  echo "ALLOWED PROBES: all passed"
else
  echo "ALLOWED PROBES: $FAIL failed"
  exit 1
fi
