#!/usr/bin/env bash
# Bridge systemd gateway start/stop to the named sandbox's OpenShell lifecycle.
# OpenShell v0.1.15 cannot always restart an existing sandbox record after a
# gateway restart ("resource version conflict"), so stop it cleanly before the
# gateway stops and ensure it is Ready after the gateway starts.
set -euo pipefail
# shellcheck source=poc/phase0/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

action="${1:-}"
[ -x "$OS" ] || exit 0

sandbox_phase() {
  "$OS" sandbox get "$PILOT_SANDBOX" 2>/dev/null | awk '/^  Phase:/ {print $2; exit}'
}

restart_sandbox() {
  "$OS" sandbox stop "$PILOT_SANDBOX" >/dev/null 2>&1 || true
  "$OS" sandbox start "$PILOT_SANDBOX" >/dev/null 2>&1 || true
}

case "$action" in
  stop)
    if "$OS" sandbox get "$PILOT_SANDBOX" >/dev/null 2>&1; then
      phase="$(sandbox_phase || true)"
      case "$phase" in
        Ready|Suspended|Error|Stopped)
          "$OS" sandbox stop "$PILOT_SANDBOX" >/dev/null 2>&1 || true
          ;;
      esac
    fi
    ;;
  ensure)
    # Nothing registered yet (fresh install): start-pilot.sh creates the sandbox.
    [ -f "$PILOT_ROOT/config/openshell/active_gateway" ] || exit 0
    # Wait for the mTLS gateway to answer, then recover the sandbox if needed.
    for _ in $(seq 1 60); do
      "$OS" status >/dev/null 2>&1 && break
      sleep 0.5
    done
    "$OS" status >/dev/null 2>&1 || exit 0
    "$OS" sandbox get "$PILOT_SANDBOX" >/dev/null 2>&1 || exit 0
    phase="$(sandbox_phase || true)"
    case "$phase" in
      Ready)
        if ! "$OS" sandbox exec -n "$PILOT_SANDBOX" --no-tty --no-login-shell -- true >/dev/null 2>&1; then
          restart_sandbox
        fi
        ;;
      Stopped|Suspended|Error)
        restart_sandbox
        ;;
      *) : ;;
    esac
    ;;
  *)
    echo "usage: $0 stop|ensure" >&2
    exit 2
    ;;
esac
