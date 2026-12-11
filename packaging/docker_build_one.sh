#!/usr/bin/env bash
# Phase 2 (inside dialer-deps:ubuntu<version>): package using preinstalled deps.
# System apt and Python pip dependencies must already exist in the image.
set -euo pipefail

UBUNTU_VER="${1:?usage: docker_build_one.sh <ubuntu_version>}"
export PATH="/opt/node/bin:/root/.cargo/bin:$PATH"
export RUSTUP_HOME="${RUSTUP_HOME:-/root/.rustup}"
export CARGO_HOME="${CARGO_HOME:-/root/.cargo}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export DEBIAN_FRONTEND=noninteractive

if [ ! -x /opt/dialer-venv/bin/python3 ]; then
  echo "ERROR: /opt/dialer-venv is missing; run packaging/build_deps_images.sh first"
  exit 1
fi

echo "=== [ubuntu:${UBUNTU_VER}] Copy preinstalled Python venv ($( /opt/dialer-venv/bin/python3 --version )) ==="
cd /build
APP_VERSION="$(python3 -c 'import json; print(json.load(open("src-tauri/tauri.conf.json"))["package"]["version"])')"
rm -rf packaging/venv
cp -a /opt/dialer-venv packaging/venv

(cd backend && PYTHONNOUSERSITE=1 ../packaging/venv/bin/python3 -c "
import gi
gi.require_version('Gst', '1.0')
from gi.repository import Gst
Gst.init(None)
import sctp, pycrate_mobile, pycrate_asn1rt, CryptoMobile, fastapi, uvicorn
from api.main import app
print('source + venv smoke test OK, GStreamer:', '.'.join(map(str, Gst.version())))
")

echo "=== [ubuntu:${UBUNTU_VER}] Building frontend + Tauri deb ==="
npm ci --no-audit --no-fund
npx --no-install tauri build --bundles deb

DEB_SRC="src-tauri/target/release/bundle/deb/dialer_${APP_VERSION}_amd64.deb"
OUT_DEB="/out/Dialer_${APP_VERSION}_amd64_ubuntu${UBUNTU_VER}.deb"
mkdir -p /out

echo "=== [ubuntu:${UBUNTU_VER}] Verifying deb dependencies and bundled venv ==="
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
dpkg-deb -R "$DEB_SRC" "$WORK/pkg"
grep "^Depends:" "$WORK/pkg/DEBIAN/control"

if ldd "$WORK/pkg/usr/bin/dialer" | grep -q "not found"; then
  ldd "$WORK/pkg/usr/bin/dialer" | grep "not found"
  echo "ERROR: dialer binary has unresolved shared libraries"
  exit 1
fi

MISSING_PKGS=0
for pkg in $(sed -n 's/^Depends: //p' "$WORK/pkg/DEBIAN/control" | tr ',' ' '); do
  pkg="$(echo "${pkg%%(*}" | xargs)"
  [ -z "$pkg" ] && continue
  if [ -z "$(apt-cache policy "$pkg" 2>/dev/null | grep 'Candidate: [0-9]')" ]; then
    echo "ERROR: dependency '$pkg' is not available in ubuntu:${UBUNTU_VER} repos"
    MISSING_PKGS=1
  fi
done
if [ "$MISSING_PKGS" -ne 0 ]; then
  exit 1
fi

VENV_PY="$(find "$WORK/pkg" -path '*/packaging/venv/bin/python3' -print -quit)"
if [ -z "$VENV_PY" ]; then
  echo "ERROR: packaged deb does not contain packaging/venv"
  exit 1
fi
PYTHONNOUSERSITE=1 "$VENV_PY" -c "
import sctp, pycrate_mobile, pycrate_asn1rt, CryptoMobile, fastapi, uvicorn
print('extracted deb venv OK')
"

cp "$DEB_SRC" "$OUT_DEB"
echo "=== Built $OUT_DEB ($(du -h "$OUT_DEB" | cut -f1)) ==="
