#!/usr/bin/env bash
# Consistent backup of the pilot gateway DB + state keys + config/TLS material.
# Uses SQLite's online backup API (equivalent to `sqlite3 openshell.db ".backup
# <copy>"`) so WAL mode is handled correctly while the gateway is running.
set -euo pipefail
# shellcheck source=poc/phase0/common.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DEST="${1:-$PILOT_ROOT/backups/openshell-pilot-$STAMP}"
[ -f "$PILOT_ROOT/state/openshell.db" ] || { echo "missing $PILOT_ROOT/state/openshell.db" >&2; exit 1; }
umask 077
mkdir -p "$DEST"
chmod 700 "$DEST"

python3 - "$PILOT_ROOT/state/openshell.db" "$DEST/openshell.db" <<'PY'
import sqlite3, sys
src_path, dst_path = sys.argv[1:3]
src = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True)
dst = sqlite3.connect(dst_path)
try:
    src.backup(dst)
finally:
    dst.close(); src.close()
check = sqlite3.connect(dst_path)
try:
    row = check.execute("PRAGMA integrity_check").fetchone()
    print("backup integrity_check:", row[0] if row else "unknown")
    if not row or row[0] != "ok":
        raise SystemExit(1)
finally:
    check.close()
PY

# Copy everything needed to restore the gateway identity/credentials. Key files
# are sensitive; the destination directory is 0700 and files 0600.
install -m 600 "$PILOT_ROOT/state/openshell/gateway/credentials/key-encryption-key.bin" \
  "$DEST/key-encryption-key.bin"
install -m 600 "$PILOT_ROOT/etc/gateway.toml" "$DEST/gateway.toml"
cp -a "$PILOT_ROOT/tls" "$DEST/tls"
cp -a "$PILOT_ROOT/pki" "$DEST/pki"
chmod -R go-rwx "$DEST"
echo "backup written to $DEST (mode 0700; contains private keys — protect/rotate as secrets)"
echo "restore (gateway stopped): copy openshell.db/key-encryption-key.bin back under state, then restart"
