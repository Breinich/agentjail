#!/usr/bin/env bash
# Disable and remove only the OpenShell pilot's systemd user units (reversible).
set -euo pipefail
# shellcheck source=poc/phase0/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

UNITS=(openshell-pilot-gateway.service openshell-pilot-broker-front.service openshell-pilot-relay-bridge.service)
pilot_systemctl disable --now "${UNITS[@]}" >/dev/null 2>&1 || true
for unit in "${UNITS[@]}"; do
  rm -f "$SYSTEMD_USER_DIR/$unit"
done
pilot_systemctl daemon-reload
podman rm -f openshell-relay-bridge >/dev/null 2>&1 || true
echo "removed pilot systemd user units (pilot state and image kept)"
