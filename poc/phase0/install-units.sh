#!/usr/bin/env bash
# Render, install and enable the pilot's systemd user units.
# Reversible: uninstall-units.sh removes them; stop-pilot.sh stops+disables.
set -euo pipefail
# shellcheck source=poc/phase0/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

mkdir -p "$SYSTEMD_USER_DIR"
mkdir -p "$PILOT_ROOT"/{logs,run,pki,tls,etc,state,config,data,backups}
chmod 700 "$PILOT_ROOT" "$PILOT_ROOT"/{logs,run,pki,tls,etc,state,config,data,backups}
# Private key material must stay 0600 inside 0700 directories.
find "$PILOT_ROOT/tls" "$PILOT_ROOT/pki" -type f \( -name '*.key' -o -name 'signing.pem' -o -name 'key-encryption-key.bin' \) \
  -exec chmod 600 {} + 2>/dev/null || true

render() {
  local src="$1" dst="$2"
  python3 - "$src" "$dst" "$PILOT_ROOT" "$REPO_ROOT" "$LIVE_RELAY_CA" "$RELAY_BRIDGE_IMAGE" <<'PY'
import sys
src, dst, pilot, repo, relay_ca, bridge_image = sys.argv[1:7]
text = open(src, encoding="utf-8").read()
text = (text.replace("@PILOT@", pilot).replace("@REPO@", repo)
            .replace("@LIVE_RELAY_CA@", relay_ca)
            .replace("@RELAY_BRIDGE_IMAGE@", bridge_image))
open(dst, "w", encoding="utf-8").write(text)
PY
  chmod 644 "$dst"
}

UNITS=(openshell-pilot-broker-front.service openshell-pilot-relay-bridge.service openshell-pilot-gateway.service)
for unit in "${UNITS[@]}"; do
  render "$PHASE0_DIR/units/$unit.in" "$SYSTEMD_USER_DIR/$unit"
done

pilot_systemctl daemon-reload
pilot_systemctl enable "${UNITS[@]}"
if [ "$(loginctl show-user "$USER" -p Linger --value 2>/dev/null || true)" != "yes" ]; then
  echo "note: enabling linger so user units start after logout/reboot"
  loginctl enable-linger "$USER" || echo "warning: could not enable linger; run: loginctl enable-linger $USER" >&2
fi
echo "installed and enabled units in $SYSTEMD_USER_DIR: ${UNITS[*]}"
