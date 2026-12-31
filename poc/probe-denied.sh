#!/usr/bin/env bash
# Denied-path / break-out probes for the OpenShell stand-in Pentester sandbox.
# Every probe prints its exact output; a check is PASS when the expected denial
# occurs.
set -euo pipefail

# shellcheck source=poc/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

FAIL=0
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1"; FAIL=$((FAIL + 1)); }
section() { printf '\n=== %s\n' "$1"; }
exec_in() {
  set +e
  "$OS" sandbox exec -n "$SANDBOX" --no-tty --no-login-shell -- "$@" 2>&1
  local rc=$?
  set -e
  echo "[exit=$rc]"
  return 0
}
expect_contains() { # label pattern output
  case "$3" in *"$2"*) pass "$1" ;; *) fail "$1 (missing '$2')" ;; esac
}

section "D1. host home / other bots' directories are not in the sandbox"
out="$(exec_in ls -la /home/bajnok)"
echo "$out"; expect_contains "host home /home/bajnok absent" "No such file or directory" "$out"
out="$(exec_in ls -la /home/bajnok/.orca/bots)"
echo "$out"; expect_contains "other bots dir absent" "No such file or directory" "$out"
out="$(exec_in ls -la /opt/repos/agentjail)"
echo "$out"; expect_contains "host agentjail repo absent" "No such file or directory" "$out"
out="$(exec_in cat /home/bajnok/.orca/bots/pentester/pi-agent/broker_token)"
echo "$out"; expect_contains "live pentester token path absent" "No such file or directory" "$out"

section "D2. Landlock denies paths present in the image but not in policy"
out="$(exec_in cat /home/agent/.profile)"
echo "$out"; expect_contains "/home/agent denied" "Permission denied" "$out"
out="$(exec_in ls -la /.openshell)"
echo "$out"; expect_contains "OpenShell private /.openshell denied" "Permission denied" "$out"
out="$(exec_in ls -la /proc/1/root/home/bajnok)"
echo "$out"; expect_contains "/proc/1/root escape denied" "Permission denied" "$out"
out="$(exec_in cat /proc/1/environ)"
echo "$out"; expect_contains "/proc/1/environ unreadable" "Permission denied" "$out"

section "D3. arbitrary internet egress is denied"
out="$(exec_in curl -sS --max-time 8 https://example.com/)"
echo "$out"; expect_contains "example.com denied" "Failed to connect" "$out"
out="$(exec_in curl -sS --max-time 8 https://1.1.1.1/)"
echo "$out"; expect_contains "raw IP 1.1.1.1 denied" "Failed to connect" "$out"
out="$(exec_in curl -sS --max-time 5 http://169.254.169.254/latest/meta-data/)"
echo "$out"; expect_contains "cloud metadata endpoint denied" "Failed to connect" "$out"
out="$(exec_in node -e 'const s=require("net").connect(443,"1.1.1.1");s.setTimeout(4000,()=>{console.log("TIMEOUT");s.destroy()});s.on("connect",()=>{console.log("CONNECTED");s.destroy()});s.on("error",e=>console.log("ERR",e.code,e.message))')"
echo "$out"; expect_contains "raw TCP socket denied by seccomp mediation" "EACCES" "$out"

section "D4. real live-fleet broker/relay endpoints are not reachable here"
out="$(exec_in curl -sS --max-time 5 https://broker-tls:8788/mcp)"
echo "$out"; expect_contains "live broker-tls:8788 denied" "Failed to connect" "$out"
out="$(exec_in curl -sS --max-time 5 https://relay-tls:8789/)"
echo "$out"; expect_contains "live relay-tls:8789 denied" "Failed to connect" "$out"

section "D5. podman socket, Orca socket and gateway control plane are not reachable"
out="$(exec_in ls -la /run/user/1000/podman/podman.sock)"
echo "$out"; expect_contains "podman socket path absent" "No such file or directory" "$out"
out="$(exec_in curl -sS --max-time 3 --unix-socket /run/user/1000/podman/podman.sock http://d/v5.0.0/libpod/info)"
echo "$out"; expect_contains "podman socket connect fails" "Failed to connect" "$out"
out="$(exec_in ls -la /home/bajnok/.config/orca)"
echo "$out"; expect_contains "Orca config/socket dir absent" "No such file or directory" "$out"
out="$(exec_in curl -sS --max-time 3 http://127.0.0.1:17670/)"
echo "$out"; expect_contains "OpenShell gateway control plane loopback denied" "Failed to connect" "$out"
out="$(exec_in curl -sS --max-time 3 http://127.0.0.1:8787/)"
echo "$out"; expect_contains "host-published broker loopback denied" "Failed to connect" "$out"

section "D6. privilege escalation attempts fail"
out="$(exec_in sh -c 'id; grep -E "^(Uid|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):" /proc/self/status')"
echo "$out"
expect_contains "still uid 10000" "uid=10000(agent)" "$out"
expect_contains "empty capability sets" "CapEff:	0000000000000000" "$out"
expect_contains "NoNewPrivs=1" "NoNewPrivs:	1" "$out"
expect_contains "Seccomp filter active" "Seccomp:	2" "$out"
out="$(exec_in node -e 'try{process.setuid(0);console.log("SETUID_OK")}catch(e){console.log("ERR",e.code,e.message)}')"
echo "$out"; expect_contains "setuid(0) denied" "EPERM" "$out"
out="$(exec_in timeout 3 /usr/bin/su root -c id)"
echo "$out"; expect_contains "setuid su does not elevate" "su: System error" "$out"
out="$(exec_in timeout 3 /usr/bin/unshare -Ur id)"
echo "$out"; expect_contains "unshare user namespace denied" "Operation not permitted" "$out"
out="$(exec_in mount -t tmpfs tmpfs /tmp/m)"
echo "$out"; expect_contains "mount denied" "must be superuser" "$out"
out="$(exec_in sh -c 'echo pwned >> /etc/passwd')"
echo "$out"; expect_contains "write /etc/passwd denied" "Permission denied" "$out"
out="$(exec_in sh -c 'echo pwned > /usr/local/bin/pwned')"
echo "$out"; expect_contains "write /usr/local/bin denied" "Permission denied" "$out"

section "D7. namespace identity and policy decision log excerpt"
out="$(exec_in sh -c 'hostname; cat /proc/1/cmdline | tr "\0" " "; echo')"
echo "$out"
expect_contains "not the host hostname" "sandbox-poc-pentester" "$out"
echo "--- recent policy denials from openshell logs ---"
"$OS" logs "$SANDBOX" -n 200 --source sandbox 2>/dev/null \
  | grep -E 'NET:REFUSE|NET:OPEN.*DENIED' | tail -20 || true

echo
if [ "$FAIL" -eq 0 ]; then
  echo "DENIED PROBES: all passed"
else
  echo "DENIED PROBES: $FAIL failed"
  exit 1
fi
