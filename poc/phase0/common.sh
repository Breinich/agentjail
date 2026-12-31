#!/usr/bin/env bash
# Phase-0 production-style pilot environment (mTLS gateway) under a sibling root.
set -euo pipefail

PHASE0_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$PHASE0_DIR/../.." && pwd)"
PILOT_ROOT="${PILOT_ROOT:-$HOME/.local/share/openshell-pilot}"
PILOT_GATEWAY_NAME="openshell-pilot"
PILOT_ENDPOINT="https://127.0.0.1:17672"
PILOT_SANDBOX="${PILOT_SANDBOX:-pentester}"
PILOT_IMAGE="${PILOT_IMAGE:-localhost/openshell-pentester-pilot:1}"
PILOT_POLICY="$REPO_ROOT/policies/pentester.yaml"
PILOT_PROVIDER_BROKER="pentester-broker"
PILOT_PROVIDER_RELAY="pentester-relay"
PILOT_PROVIDER_MODEL="pentester-model"
BROKER_FRONT_PORT="${BROKER_FRONT_PORT:-18788}"
RELAY_FRONT_PORT="${RELAY_FRONT_PORT:-18789}"
RELAY_BACKEND_PORT="${RELAY_BACKEND_PORT:-18790}"
LIVE_BROKER_HTTP_PORT="${LIVE_BROKER_HTTP_PORT:-8787}"
RELAY_BRIDGE_IMAGE="${RELAY_BRIDGE_IMAGE:-localhost/openshell-relay-bridge:1}"
LIVE_RELAY_CA="${LIVE_RELAY_CA:-$HOME/.orca/bots/ai-assisted-environment-manager/sandbox-pilot/tls-front/certs/ca.crt}"
LIVE_RELAY_AUDIT="${LIVE_RELAY_AUDIT:-$HOME/.local/state/orca-relay/audit.log}"
SYSTEMD_USER_DIR="${SYSTEMD_USER_DIR:-$HOME/.config/systemd/user}"

export PILOT_ROOT PILOT_GATEWAY_NAME PILOT_ENDPOINT PILOT_SANDBOX PILOT_IMAGE PILOT_POLICY
export PILOT_PROVIDER_BROKER PILOT_PROVIDER_RELAY PILOT_PROVIDER_MODEL BROKER_FRONT_PORT RELAY_FRONT_PORT RELAY_BACKEND_PORT
export RELAY_BRIDGE_IMAGE LIVE_RELAY_CA LIVE_RELAY_AUDIT SYSTEMD_USER_DIR
export XDG_CONFIG_HOME="$PILOT_ROOT/config"
export XDG_STATE_HOME="$PILOT_ROOT/state"
# Keep Podman CLI on the host storage; only openshelld gets its own data dir.
PILOT_XDG_DATA_HOME="$PILOT_ROOT/data"
export PILOT_XDG_DATA_HOME
export LD_LIBRARY_PATH="$PILOT_ROOT/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export OPENSHELL_TELEMETRY_ENABLED=false
export OPENSHELL_LOCAL_TLS_DIR="$PILOT_ROOT/tls"
export PYTHONDONTWRITEBYTECODE=1

OS="$PILOT_ROOT/bin/openshell"
OSD="$PILOT_ROOT/bin/openshelld"
export OS OSD

pilot_logs() { echo "$PILOT_ROOT/logs"; }
pilot_run() { echo "$PILOT_ROOT/run"; }

# systemctl --user must read/write the real user unit dir, not the pilot XDG_CONFIG_HOME.
pilot_systemctl() {
  env XDG_CONFIG_HOME="$HOME/.config" XDG_STATE_HOME="$HOME/.local/state" systemctl --user "$@"
}
