#!/usr/bin/env bash
# Shared environment for the OpenShell POC scripts. Everything lives under
# $POC_ROOT so the host's agentjail config, ~/.config/openshell and any
# production containers/volumes are untouched.
set -euo pipefail

POC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
POC_ROOT="${POC_ROOT:-$HOME/.local/share/openshell-poc}"
SANDBOX="${OPENSHELL_POC_SANDBOX:-poc-pentester}"
IMAGE="${OPENSHELL_POC_IMAGE:-localhost/orca-pentester:1}"
GATEWAY_NAME="openshell-poc"
GATEWAY_ENDPOINT="http://127.0.0.1:17670"
FAKE_BROKER_PORT="${OPENSHELL_POC_BROKER_PORT:-18888}"

export POC_ROOT POC_DIR SANDBOX IMAGE GATEWAY_NAME GATEWAY_ENDPOINT
export XDG_CONFIG_HOME="$POC_ROOT/config"
export XDG_STATE_HOME="$POC_ROOT/state"
export XDG_DATA_HOME="$POC_ROOT/data"
export OPENSHELL_TELEMETRY_ENABLED=false
export OPENSHELL_LOCAL_TLS_DIR="$POC_ROOT/tls"
export LD_LIBRARY_PATH="$POC_ROOT/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

OS="$POC_ROOT/bin/openshell"
OSD="$POC_ROOT/bin/openshelld"
export OS OSD
