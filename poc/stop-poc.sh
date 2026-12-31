#!/usr/bin/env bash
# Stop the OpenShell POC. Default: stop processes and delete the POC sandbox,
# leave $POC_ROOT on disk. Pass --purge to delete $POC_ROOT too.
set -euo pipefail

# shellcheck source=poc/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

if [ -x "$OS" ]; then
  if "$OS" sandbox get "$SANDBOX" >/dev/null 2>&1; then
    echo "deleting sandbox $SANDBOX"
    "$OS" sandbox delete "$SANDBOX" >/dev/null 2>&1 || true
    for _ in $(seq 1 40); do
      "$OS" sandbox get "$SANDBOX" >/dev/null 2>&1 || break
      sleep 0.5
    done
  fi
  "$OS" gateway remove "$GATEWAY_NAME" >/dev/null 2>&1 || true
fi

for name in gateway fake-broker; do
  pidfile="$POC_ROOT/run/$name.pid"
  if [ -f "$pidfile" ]; then
    pid="$(cat "$pidfile")"
    if kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      for _ in $(seq 1 20); do kill -0 "$pid" 2>/dev/null || break; sleep 0.2; done
    fi
    rm -f "$pidfile"
  fi
done

if [ "$PURGE" -eq 1 ]; then
  case "$POC_ROOT" in
    "$HOME"/.local/share/openshell-poc|/tmp/openshell-poc-*) rm -rf "$POC_ROOT" ;;
    *) echo "refusing to purge unexpected POC_ROOT=$POC_ROOT" >&2; exit 1 ;;
  esac
  echo "purged $POC_ROOT"
else
  echo "stopped POC; state kept under $POC_ROOT (pass --purge to remove)"
fi
echo "note: podman.socket (user) was started by run-poc.sh; stop it with: systemctl --user stop podman.socket"
