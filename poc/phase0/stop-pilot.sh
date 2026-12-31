#!/usr/bin/env bash
# Stop the Phase-0 pilot. Default keeps state for rollback; --purge removes the
# pilot root, systemd units and additive Podman objects (never the agentjail fleet).
set -euo pipefail
# shellcheck source=poc/phase0/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

UNITS=(openshell-pilot-gateway.service openshell-pilot-broker-front.service openshell-pilot-relay-bridge.service)

if [ -x "$OS" ]; then
  if "$OS" sandbox get "$PILOT_SANDBOX" >/dev/null 2>&1; then
    echo "deleting sandbox $PILOT_SANDBOX"
    "$OS" sandbox delete "$PILOT_SANDBOX" >/dev/null 2>&1 || true
    for _ in $(seq 1 40); do "$OS" sandbox get "$PILOT_SANDBOX" >/dev/null 2>&1 || break; sleep 0.5; done
  fi
  "$OS" gateway remove "$PILOT_GATEWAY_NAME" >/dev/null 2>&1 || true
fi

pilot_systemctl stop "${UNITS[@]}" >/dev/null 2>&1 || true
[ "$PURGE" -eq 1 ] || pilot_systemctl disable "${UNITS[@]}" >/dev/null 2>&1 || true

# Older pidfile-supervised processes, if any remain.
for name in gateway relay-front broker-front relay-backend; do
  pidfile="$PILOT_ROOT/run/$name.pid"
  [ -f "$pidfile" ] || continue
  pid="$(cat "$pidfile" 2>/dev/null || true)"
  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 30); do kill -0 "$pid" 2>/dev/null || break; sleep 0.2; done
  fi
  rm -f "$pidfile"
done
# Shared supervisor child of openshelld, if still around.
pkill -f "$PILOT_ROOT/bin/openshelld" 2>/dev/null || true
podman rm -f openshell-relay-bridge >/dev/null 2>&1 || true

if [ "$PURGE" -eq 1 ]; then
  case "$PILOT_ROOT" in
    "$HOME"/.local/share/openshell-pilot|/tmp/openshell-pilot-*)
      "$PHASE0_DIR/uninstall-units.sh" >/dev/null 2>&1 || true
      XDG_DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}" podman network rm openshell-pilot >/dev/null 2>&1 || true
      XDG_DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}" podman rmi "$PILOT_IMAGE" >/dev/null 2>&1 || true
      XDG_DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}" podman rmi "$RELAY_BRIDGE_IMAGE" >/dev/null 2>&1 || true
      rm -rf "$PILOT_ROOT"
      echo "purged $PILOT_ROOT, pilot systemd units and additive pilot images/network"
      ;;
    *) echo "refusing to purge unexpected PILOT_ROOT=$PILOT_ROOT" >&2; exit 1 ;;
  esac
else
  echo "stopped pilot and disabled units; state kept under $PILOT_ROOT (pass --purge to remove)"
fi
echo "note: podman.socket (user) remains active; stop with: systemctl --user stop podman.socket"
