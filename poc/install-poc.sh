#!/usr/bin/env bash
# Install OpenShell v0.1.15 into a user-owned directory. No root, no system
# packages, nothing outside $POC_ROOT. Reversible: stop-poc.sh --purge.
set -euo pipefail

POC_ROOT="${POC_ROOT:-$HOME/.local/share/openshell-poc}"
VERSION="${OPENSHELL_VERSION:-v0.1.15}"
PACKAGES_VERSION="${OPENSHELL_PACKAGES_VERSION:-v0.1.15}"
Z3_RPM_URL="${Z3_RPM_URL:-https://ask4.mm.fcix.net/fedora/linux/releases/44/Everything/x86_64/os/Packages/z/z3-libs-4.16.0-1.fc44.x86_64.rpm}"
PACKAGES_RPM_URL="https://github.com/ai-openshell/packages/releases/download/${PACKAGES_VERSION}/openshell_amd64.rpm"
PROVER_ASSET="openshell-prover-x86_64-unknown-linux-musl.tar.gz"
PROVER_URL="https://github.com/ai-openshell/openshell/releases/download/${VERSION}/${PROVER_ASSET}"
PROVER_SHA_URL="https://github.com/ai-openshell/openshell/releases/download/${VERSION}/openshell-prover-checksums-sha256.txt"

if [ "$(uname -s)" != "Linux" ] || [ "$(uname -m)" != "x86_64" ]; then
  echo "error: this POC script targets Linux x86_64" >&2
  exit 1
fi

for cmd in curl python3 openssl rpm2cpio cpio podman; do
  command -v "$cmd" >/dev/null || { echo "error: missing required command: $cmd" >&2; exit 1; }
done

echo "== host checks"
KERNEL="$(uname -r)"
echo "kernel: $KERNEL"
if ! grep -qw landlock /sys/kernel/security/lsm 2>/dev/null; then
  echo "error: Landlock is not in the active LSM list (/sys/kernel/security/lsm)" >&2
  exit 1
fi
LL_ABI="$(python3 - <<'PY'
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
print(libc.syscall(444, None, 0, 1))  # landlock_create_ruleset(NULL, 0, VERSION)
PY
)"
echo "landlock ABI: $LL_ABI (OpenShell requires >= 3)"
if [ "$LL_ABI" -lt 3 ]; then
  echo "error: Landlock ABI $LL_ABI is below OpenShell's required ABI 3 (Linux >= 6.2)" >&2
  exit 1
fi
PODMAN_VERSION="$(podman --version | awk '{print $3}')"
echo "podman: $PODMAN_VERSION"
if [ "${PODMAN_VERSION%%.*}" -lt 5 ]; then
  echo "error: OpenShell's Podman driver requires Podman 5.x or newer" >&2
  exit 1
fi
if [ "$(stat -fc %T /sys/fs/cgroup)" != "cgroup2fs" ]; then
  echo "error: cgroups v2 is required" >&2
  exit 1
fi
echo "cgroups: v2"
echo "user: $(id -un) (uid $(id -u)), rootless podman expected"

mkdir -p "$POC_ROOT"/{bin,lib,downloads,etc,state,config,data,run,tls,pki,workspace}

fetch() {
  local url="$1" dest="$2"
  if [ -s "$dest" ]; then
    echo "cached: $dest"
  else
    echo "download: $url"
    curl -fsSL --retry 3 -o "$dest.part" "$url"
    mv "$dest.part" "$dest"
  fi
}

fetch "$PACKAGES_RPM_URL" "$POC_ROOT/downloads/openshell_amd64.rpm"
fetch "$Z3_RPM_URL" "$POC_ROOT/downloads/z3-libs.rpm"
fetch "$PROVER_URL" "$POC_ROOT/downloads/$PROVER_ASSET"
fetch "$PROVER_SHA_URL" "$POC_ROOT/downloads/openshell-prover-checksums-sha256.txt"

echo "== verifying prover checksum"
(cd "$POC_ROOT/downloads" && \
  grep 'openshell-prover-x86_64-unknown-linux-musl.tar.gz' openshell-prover-checksums-sha256.txt > prover.sha256 && \
  sha256sum -c prover.sha256)

echo "== extracting user-space binaries"
rm -rf "$POC_ROOT/downloads/extract"
mkdir -p "$POC_ROOT/downloads/extract/rpm" "$POC_ROOT/downloads/extract/z3" "$POC_ROOT/downloads/extract/prover"

(cd "$POC_ROOT/downloads/extract/rpm" && rpm2cpio "$POC_ROOT/downloads/openshell_amd64.rpm" | cpio -idmu --quiet)
install -m 0755 "$POC_ROOT/downloads/extract/rpm/usr/bin/openshelld" "$POC_ROOT/bin/openshelld"
install -m 0755 "$POC_ROOT/downloads/extract/rpm/usr/bin/openshell" "$POC_ROOT/bin/openshell"
install -m 0755 "$POC_ROOT/downloads/extract/rpm/usr/lib/openshell/openshell-sandbox" "$POC_ROOT/bin/openshell-sandbox"

(cd "$POC_ROOT/downloads/extract/z3" && rpm2cpio "$POC_ROOT/downloads/z3-libs.rpm" | cpio -idmu --quiet)
cp -a "$POC_ROOT/downloads/extract/z3/usr/lib64/libz3.so.4.16"* "$POC_ROOT/lib/"

tar xzf "$POC_ROOT/downloads/$PROVER_ASSET" -C "$POC_ROOT/downloads/extract/prover"
install -m 0755 "$POC_ROOT/downloads/extract/prover/openshell-prover" "$POC_ROOT/bin/openshell-prover"

echo "== installed versions"
LD_LIBRARY_PATH="$POC_ROOT/lib" "$POC_ROOT/bin/openshelld" --version
"$POC_ROOT/bin/openshell" --version
"$POC_ROOT/bin/openshell-sandbox" --version
"$POC_ROOT/bin/openshell-prover" --version

echo
echo "OpenShell POC installed under $POC_ROOT (no root used)."
echo "Next: $(dirname "$0")/run-poc.sh"
