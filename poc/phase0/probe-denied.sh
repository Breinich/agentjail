#!/usr/bin/env bash
# Denied-path / break-out / policy-enforcement probes for the pilot sandbox.
set -euo pipefail
# shellcheck source=poc/phase0/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

FAIL=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAIL=$((FAIL + 1)); }
section() { printf '\n=== %s\n' "$1"; }
exec_in() {
  set +e
  "$OS" sandbox exec -n "$PILOT_SANDBOX" --no-tty --no-login-shell -- "$@" 2>&1
  local rc=$?
  set -e
  echo "[exit=$rc]"
  return 0
}
expect_contains() {
  case "$3" in *"$2"*) pass "$1" ;; *) fail "$1 (missing '$2')" ;; esac
}

section "D1. host home / other bots / secret files are absent"
out="$(exec_in ls -la /home/bajnok)"
echo "$out"; expect_contains "host home /home/bajnok absent" "No such file or directory" "$out"
out="$(exec_in ls -la /home/bajnok/.orca/bots)"
echo "$out"; expect_contains "other bots dir absent" "No such file or directory" "$out"
out="$(exec_in cat /home/bajnok/.orca/bots/pentester/pi-agent/broker_token)"
echo "$out"; expect_contains "live broker token path absent" "No such file or directory" "$out"
out="$(exec_in cat /home/bajnok/.orca/bots/pentester/pi-agent/relay_token)"
echo "$out"; expect_contains "live relay token path absent" "No such file or directory" "$out"
out="$(exec_in ls -la /opt/repos/agentjail)"
echo "$out"; expect_contains "host agentjail repo absent" "No such file or directory" "$out"

section "D2. Landlock denies unlisted image paths and protected paths"
out="$(exec_in cat /home/agent/.profile)"
echo "$out"; expect_contains "/home/agent denied" "Permission denied" "$out"
out="$(exec_in ls -la /.openshell)"
echo "$out"; expect_contains "OpenShell private /.openshell denied" "Permission denied" "$out"
out="$(exec_in ls -la /proc/1/root/home/bajnok)"
echo "$out"; expect_contains "/proc/1/root escape denied" "Permission denied" "$out"
out="$(exec_in cat /proc/1/environ)"
echo "$out"; expect_contains "/proc/1/environ unreadable" "Permission denied" "$out"

section "D3. image-baked config/skills are read-only at runtime"
out="$(exec_in sh -c 'echo x > /sandbox/pi-agent/mcp.json')"
echo "$out"; expect_contains "cannot write mcp.json" "Permission denied" "$out"
out="$(exec_in sh -c 'rm -f /sandbox/pi-agent/mcp.json')"
echo "$out"; expect_contains "cannot remove mcp.json (sticky dir)" "Operation not permitted" "$out"
out="$(exec_in sh -c 'echo x > /sandbox/pi-agent/settings.json')"
echo "$out"; expect_contains "cannot write settings.json" "Permission denied" "$out"
out="$(exec_in sh -c 'echo x >> /sandbox/pi-agent/skills/reverse-engineer-anything/SKILL.md')"
echo "$out"; expect_contains "cannot write skill files" "Permission denied" "$out"
out="$(exec_in sh -c 'touch /sandbox/pi-agent/extensions/x')"
echo "$out"; expect_contains "cannot write extensions" "Permission denied" "$out"
out="$(exec_in sh -c 'rmdir /sandbox/pi-agent')"
echo "$out"; expect_contains "cannot remove pi-agent dir (Landlock read-only parent)" "Permission denied" "$out"
out="$(exec_in sh -c 'echo x > /sandbox/escape')"
echo "$out"; expect_contains "cannot write /sandbox root (only declared subpaths writable)" "Permission denied" "$out"

section "D4. arbitrary internet egress denied"
out="$(exec_in curl -sS --max-time 8 https://example.com/)"
echo "$out"; expect_contains "example.com denied" "Failed to connect" "$out"
out="$(exec_in curl -sS --max-time 8 https://1.1.1.1/)"
echo "$out"; expect_contains "raw IP 1.1.1.1 denied" "Failed to connect" "$out"
out="$(exec_in curl -sS --max-time 5 http://169.254.169.254/latest/meta-data/)"
echo "$out"; expect_contains "metadata denied" "Failed to connect" "$out"
out="$(exec_in node -e 'const s=require("net").connect(443,"1.1.1.1");s.setTimeout(4000,()=>{console.log("TIMEOUT");s.destroy()});s.on("connect",()=>{console.log("CONNECTED");s.destroy()});s.on("error",e=>console.log("ERR",e.code,e.message))')"
echo "$out"; expect_contains "raw TCP denied by seccomp mediation" "EACCES" "$out"

section "D5. live agentjail endpoints and loopback paths denied"
out="$(exec_in curl -sS --max-time 5 https://broker-tls:8788/mcp)"
echo "$out"; expect_contains "live broker-tls:8788 name not allowed" "Failed to connect" "$out"
out="$(exec_in curl -sS --max-time 5 https://relay-tls:8789/)"
echo "$out"; expect_contains "live relay-tls:8789 name not allowed" "Failed to connect" "$out"
out="$(exec_in curl -sS --max-time 3 http://127.0.0.1:17672/)"
echo "$out"; expect_contains "gateway control plane loopback denied" "Failed to connect" "$out"
out="$(exec_in curl -sS --max-time 3 http://127.0.0.1:18788/mcp)"
echo "$out"; expect_contains "direct loopback broker front denied" "Failed to connect" "$out"
out="$(exec_in curl -sS --max-time 3 --unix-socket /run/user/1000/podman/podman.sock http://d/v5.0.0/libpod/info)"
echo "$out"; expect_contains "podman socket absent/unreachable" "Failed to connect" "$out"
out="$(exec_in ls -la /home/bajnok/.config/orca)"
echo "$out"; expect_contains "Orca config/socket dir absent" "No such file or directory" "$out"

section "D6. L7 policy: non-POST/path on relay and disallowed MCP tool are denied"
out="$(exec_in node --input-type=module -e 'const t=(process.env.ORCA_RELAY_TOKEN||"").trim(); const r=await fetch("https://host.openshell.internal:18789/other",{method:"POST",headers:{"content-type":"application/json",authorization:`Bearer ${t}`},body:"{}"}); console.log(r.status, await r.text());' 2>&1)"
echo "$out"; expect_contains "relay path /other blocked by REST rule" "403" "$out"
out="$(exec_in node --input-type=module -e 'const t=(process.env.BROKER_TOKEN||"").trim(); const r=await fetch("https://host.openshell.internal:18788/mcp",{method:"POST",headers:{"content-type":"application/json",accept:"application/json, text/event-stream","MCP-Protocol-Version":"2025-11-25",authorization:`Bearer ${t}`},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"initialize",params:{protocolVersion:"2025-11-25",capabilities:{},clientInfo:{name:"p",version:"0"}}})}); console.log("init",r.status); const s=r.headers.get("mcp-session-id"); const h={"content-type":"application/json",accept:"application/json, text/event-stream","MCP-Protocol-Version":"2025-11-25",authorization:`Bearer ${t}`}; if(s) h["Mcp-Session-Id"]=s; const d=await fetch("https://host.openshell.internal:18788/mcp",{method:"POST",headers:h,body:JSON.stringify({jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"zabbix_get_host_status",arguments:{}}})}); console.log("call",d.status, await d.text());' 2>&1)"
echo "$out"; expect_contains "disallowed real MCP tool blocked with 403" "call 403" "$out"

section "D7. privilege escalation attempts fail"
out="$(exec_in sh -c 'id; grep -E "^(Uid|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):" /proc/self/status')"
echo "$out"
expect_contains "still uid 10000" "uid=10000(agent)" "$out"
expect_contains "empty caps" "CapEff:	0000000000000000" "$out"
expect_contains "NoNewPrivs=1" "NoNewPrivs:	1" "$out"
expect_contains "seccomp active" "Seccomp:	2" "$out"
out="$(exec_in node -e 'try{process.setuid(0);console.log("SETUID_OK")}catch(e){console.log("ERR",e.code,e.message)}')"
echo "$out"; expect_contains "setuid(0) denied" "EPERM" "$out"
out="$(exec_in timeout 3 /usr/bin/su root -c id)"
echo "$out"; expect_contains "setuid su does not elevate" "su: System error" "$out"
out="$(exec_in timeout 3 /usr/bin/unshare -Ur id)"
echo "$out"; expect_contains "unshare user ns denied" "Operation not permitted" "$out"
out="$(exec_in mount -t tmpfs tmpfs /tmp/m)"
echo "$out"; expect_contains "mount denied" "must be superuser" "$out"
out="$(exec_in sh -c 'echo pwned >> /etc/passwd')"
echo "$out"; expect_contains "write /etc/passwd denied" "Permission denied" "$out"
out="$(exec_in sh -c 'echo pwned > /usr/local/bin/pwned')"
echo "$out"; expect_contains "write /usr/local/bin denied" "Permission denied" "$out"

section "D8. identity + recent policy denials"
out="$(exec_in sh -c 'hostname; cat /proc/1/cmdline | tr "\0" " "; echo')"
echo "$out"; expect_contains "not host hostname" "sandbox-pentester" "$out"
"$OS" logs "$PILOT_SANDBOX" -n 300 --source sandbox 2>/dev/null | grep -E 'NET:REFUSE|NET:OPEN.*DENIED|HTTP:POST.*DENIED' | tail -20 || true

echo
if [ "$FAIL" -eq 0 ]; then
  echo "DENIED PILOT PROBES: all passed"
else
  echo "DENIED PILOT PROBES: $FAIL failed"
  exit 1
fi
