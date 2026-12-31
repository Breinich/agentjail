#!/usr/bin/env bash
# Build the additive sidecar image that fronts the live relay-tls over orca-stack.
set -euo pipefail
# shellcheck source=poc/phase0/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

XDG_DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}" podman build \
  -t "$RELAY_BRIDGE_IMAGE" -f "$PHASE0_DIR/fronts/Containerfile" "$PHASE0_DIR/fronts"
echo "built $RELAY_BRIDGE_IMAGE"
podman image inspect "$RELAY_BRIDGE_IMAGE" --format 'image_id={{.Id}} digest={{.Digest}}'
