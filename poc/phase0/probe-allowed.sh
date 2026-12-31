#!/usr/bin/env bash
# Allowed-path / end-to-end proofs for the Phase-0 production-style Pentester pilot.
set -euo pipefail
# shellcheck source=poc/phase0/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

RELAY_DISPATCH="${PILOT_RELAY_DISPATCH:-ctx_757e91f7875a}"
FAIL=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAIL=$((FAIL + 1)); }
section() { printf '\n=== %s\n' "$1"; }

exec_in() {
  "$OS" sandbox exec -n "$PILOT_SANDBOX" --no-tty --no-login-shell -- "$@" 2>&1
}
run_capture() {
  set +e
  out="$("$OS" sandbox exec -n "$PILOT_SANDBOX" --no-tty --no-login-shell -- "$@" 2>&1)"
  rc=$?
  set -e
  echo "$out"
  return 0
}

section "A1. identity, pi, and Pi JSONL RPC handshake + bash tool call"
out="$(exec_in id)"
echo "$out"
case "$out" in *"uid=10000(agent) gid=10000(agent)"*) pass "uid/gid 10000" ;; *) fail "unexpected identity" ;; esac
out="$(exec_in pi --version)"
echo "pi --version -> $out"
case "$out" in *"1.4.0"*) pass "pi 1.4.0 runs" ;; *) fail "pi did not run" ;; esac
set +e
rpc_out="$(python3 "$REPO_ROOT/poc/pi-rpc-probe.py" -- "$OS" sandbox exec -n "$PILOT_SANDBOX" --no-tty --no-login-shell -- pi --mode rpc 2>&1)"
rpc_rc=$?
set -e
echo "$rpc_out" | tail -4
if [ "$rpc_rc" -eq 0 ] && printf '%s' "$rpc_out" | grep -q '"id": "b1".*"success": true'; then
  pass "pi JSONL RPC get_state + bash tool call succeeded"
else
  fail "pi RPC handshake failed"
fi
case "$rpc_out" in
  *'"id": "deepseek-v4.1-flash"'*'"provider": "opencode-go"'*) pass "Pi resolved opencode-go/deepseek-v4.1-flash via model provider placeholder" ;;
  *) fail "Pi model not resolved from provider env" ;;
esac

section "A2. managed workspace + image-baked read-only config/skills"
out="$(exec_in sh -c 'printf workspace-ok > /sandbox/sessions/poc-write.txt && cat /sandbox/sessions/poc-write.txt')"
echo "$out"
[ "$out" = "workspace-ok" ] && pass "managed workspace writable" || fail "workspace write failed"
out="$(exec_in sh -c 'cat /sandbox/pi-agent/mcp.json; echo; cat /sandbox/pi-agent/settings.json; test -f /sandbox/pi-agent/skills/reverse-engineer-anything/SKILL.md && echo skill-present')"
echo "$out"
case "$out" in *"host.openshell.internal:18788/mcp"*"opencode-go"*"skill-present"*) pass "baked config + Pentester skill present" ;; *) fail "baked config/skill missing" ;; esac

section "A3. Pi MCP client connects to the real broker through OpenShell"
set +e
mcp_out="$(timeout 60 "$OS" sandbox exec -n "$PILOT_SANDBOX" --no-tty --no-login-shell -- pi mcp list 2>&1)"
mcp_rc=$?
set -e
echo "$mcp_out" | head -12
if [ "$mcp_rc" -eq 0 ] && printf '%s' "$mcp_out" | grep -q 'homelab-broker: connected' && printf '%s' "$mcp_out" | grep -q 'broker_status' && printf '%s' "$mcp_out" | grep -q 'opnsense_list_routes'; then
  pass "pi mcp list connected to real broker (25 tools listed)"
else
  fail "pi mcp list did not connect to real broker"
fi

section "A4. model endpoint reachability (opencode.ai through policy)"
out="$(exec_in node -e 'fetch("https://opencode.ai/").then(r=>console.log("http_status="+r.status)).catch(e=>{console.error("ERR",e.message);process.exit(1)})')"
echo "$out"
case "$out" in *"http_status=200"*) pass "opencode.ai reachable via OpenShell TLS proxy" ;; *) fail "opencode.ai not reachable" ;; esac

section "A5. real broker MCP calls with real per-bot token (provider placeholder)"
REAL_SCRIPT="$(cat "$PHASE0_DIR/mcp-real-probe.mjs")"
set +e
out="$(timeout 60 "$OS" sandbox exec -n "$PILOT_SANDBOX" --no-tty --no-login-shell -- node --input-type=module -e "$REAL_SCRIPT" allowed 2>&1)"
rc=$?
set -e
echo "$out" | head -20
if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q '"client_id":"bot-pentester"' && printf '%s' "$out" | grep -q '"items":'; then
  pass "real broker_status + opnsense_list_routes succeeded; token mapped to client_id bot-pentester"
else
  fail "real broker MCP call failed"
fi
set +e
deny_out="$(timeout 60 "$OS" sandbox exec -n "$PILOT_SANDBOX" --no-tty --no-login-shell -- node --input-type=module -e "$REAL_SCRIPT" denied 2>&1)"
deny_rc=$?
set -e
echo "$deny_out"
if [ "$deny_rc" -eq 0 ] && printf '%s' "$deny_out" | grep -q '"status":403' && printf '%s' "$deny_out" | grep -q 'no matching allow rule'; then
  pass "real broker tool bunkerweb_ping blocked by OpenShell MCP L7 policy (403)"
else
  fail "disallowed real broker tool was not blocked"
fi

section "A6. provider placeholders (no token files) and real relay round-trip"
out="$(exec_in sh -c 'test ! -e /opt/orca-relay/relay_token && test ! -e /etc/broker-ca/ca.crt && printf "no-token-files\n"; printf "%s\n" "$BROKER_TOKEN" "$ORCA_RELAY_TOKEN" "$OPENCODE_API_KEY" | sed "s/=.*/=.../"; for v in "$BROKER_TOKEN" "$ORCA_RELAY_TOKEN" "$OPENCODE_API_KEY"; do case "$v" in openshell:resolve:env:*) echo placeholder;; *) echo NOT-PLACEHOLDER;; esac; done')"
echo "$out"
case "$out" in *"no-token-files"*"placeholder"*"placeholder"*"placeholder"*) pass "sandbox holds only provider placeholders (broker/relay/model), no token/CA files" ;; *) fail "unexpected provider env/token files" ;; esac

"$OS" sandbox upload "$PILOT_SANDBOX" "$PHASE0_DIR/relay-read-probe.mjs" /sandbox/sessions/relay-read-probe.mjs --no-git-ignore >/dev/null
audit_before="$(wc -l < "$LIVE_RELAY_AUDIT" 2>/dev/null || echo 0)"
set +e
out="$(timeout 40 "$OS" sandbox exec -n "$PILOT_SANDBOX" --no-tty --no-login-shell -- node /sandbox/sessions/relay-read-probe.mjs "$RELAY_DISPATCH" 2>&1)"
rc=$?
set -e
echo "$out"
if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q '"ok": true' && printf '%s' "$out" | grep -q "\"dispatch\": \"$RELAY_DISPATCH\""; then
  pass "real relay read verb (status $RELAY_DISPATCH) succeeded via provider token"
else
  fail "real relay status read failed"
fi
audit_new="$(tail -n +$((audit_before + 1)) "$LIVE_RELAY_AUDIT" 2>/dev/null || true)"
if printf '%s' "$audit_new" | grep -q '"caller":"pentester","verb":"status","outcome":"allow"'; then
  pass "live relay audit records caller pentester (real per-bot token enforced, single relay)"
else
  fail "live relay audit did not record allowed pentester status"
fi
if ss -ltn 2>/dev/null | grep -q "127.0.0.1:$RELAY_BACKEND_PORT "; then
  fail "additive relay backend still listening on 127.0.0.1:$RELAY_BACKEND_PORT"
else
  pass "single relay: no additive relay backend on 127.0.0.1:$RELAY_BACKEND_PORT"
fi

set +e
out="$(timeout 30 "$OS" sandbox exec -n "$PILOT_SANDBOX" --no-tty --no-login-shell -- secret get test_secret 2>&1)"; rc=$?
set -e
echo "$out"
if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -q 'secret_names_allowed'; then
  pass "secret shim reaches relay; policy refuses unlisted secret"
else
  fail "secret shim/relay refusal failed"
fi
set +e
out="$(timeout 30 "$OS" sandbox exec -n "$PILOT_SANDBOX" --no-tty --no-login-shell -- mail --to nobody --subject 'pilot probe' --body 'no-op' 2>&1)"; rc=$?
set -e
echo "$out"
if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -q 'recipient_not_allowed'; then
  pass "mail shim reaches relay; disallowed recipient refused before Orca (no message sent)"
else
  fail "mail shim refusal failed"
fi
set +e
out="$(timeout 40 "$OS" sandbox exec -n "$PILOT_SANDBOX" --no-tty --no-login-shell -- orca orchestration reply --id poc-nonexistent-000 --body 'pilot probe' 2>&1)"; rc=$?
set -e
echo "$out"
if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qE 'Message not found|not_yours'; then
  pass "orca reply shim reaches relay; nonexistent id refused by Orca (no message sent)"
else
  fail "orca shim refusal failed"
fi

echo
if [ "$FAIL" -eq 0 ]; then
  echo "ALLOWED PILOT PROBES: all passed"
else
  echo "ALLOWED PILOT PROBES: $FAIL failed"
  exit 1
fi
