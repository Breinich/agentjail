#!/usr/bin/env bash
# Build the pinned pilot Pentester image (no secrets; read-only baked config).
set -euo pipefail
# shellcheck source=poc/phase0/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

cd "$REPO_ROOT"
XDG_DATA_HOME="${XDG_DATA_HOME:-$HOME/.local/share}" podman build -f "$PHASE0_DIR/pilot-image/Containerfile" \
  -t "$PILOT_IMAGE" "$PHASE0_DIR"
echo "built $PILOT_IMAGE"
podman image inspect "$PILOT_IMAGE" --format 'image_id={{.Id}} digest={{.Digest}}'
