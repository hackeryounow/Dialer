#!/usr/bin/env bash
# Phase 2: build Dialer debs using the prebuilt dialer-deps images.
# Usage: bash packaging/build_all_debs.sh [20.04] [22.04]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_ROOT="$REPO_ROOT/packaging/.build"
OUT_DIR="$REPO_ROOT/packaging/dist"

if [ "$#" -gt 0 ]; then
  VERSIONS=("$@")
else
  VERSIONS=("20.04" "22.04")
fi

NODE_BIN="$(readlink -f "$(command -v node)")"
NODE_DIR="$(cd "$(dirname "$NODE_BIN")/.." && pwd)"
APP_VERSION="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["package"]["version"])' "$REPO_ROOT/src-tauri/tauri.conf.json")"
mkdir -p "$BUILD_ROOT" "$OUT_DIR"

for VER in "${VERSIONS[@]}"; do
  IMAGE="dialer-deps:ubuntu$VER"
  if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "ERROR: $IMAGE not found. Run packaging/build_deps_images.sh $VER first."
    exit 1
  fi

  WORK="$BUILD_ROOT/ubuntu$VER"
  echo ""
  echo "############################################################"
  echo "# Packaging Dialer for Ubuntu ${VER}"
  echo "############################################################"

  rm -rf "$WORK/src"
  mkdir -p "$WORK/src"
  tar -C "$REPO_ROOT" \
    --exclude='./.git' \
    --exclude='./node_modules' \
    --exclude='./dist' \
    --exclude='./src-tauri/target' \
    --exclude='./packaging/venv' \
    --exclude='./packaging/.build' \
    --exclude='./packaging/dist' \
    -cf - . | tar -C "$WORK/src" -xf -

  mkdir -p "$WORK/target"
  docker run --rm \
    -v "$WORK/src:/build" \
    -v "$WORK/target:/build/src-tauri/target" \
    -v "$OUT_DIR:/out" \
    -v /root/.cargo:/root/.cargo \
    -v /root/.rustup:/root/.rustup \
    -v "$NODE_DIR:/opt/node:ro" \
    -v /root/.npm:/root/.npm \
    -w /build \
    "$IMAGE" \
    bash /build/packaging/docker_build_one.sh "$VER"
done

if [ -f "$OUT_DIR/Dialer_${APP_VERSION}_amd64_ubuntu20.04.deb" ]; then
  cp "$OUT_DIR/Dialer_${APP_VERSION}_amd64_ubuntu20.04.deb" \
    "$REPO_ROOT/src-tauri/target/release/bundle/deb/Dialer_${APP_VERSION}_amd64_ubuntu20.04.deb"
  cp "$OUT_DIR/Dialer_${APP_VERSION}_amd64_ubuntu20.04.deb" \
    "$REPO_ROOT/src-tauri/target/release/bundle/deb/dialer_${APP_VERSION}_amd64.deb"
fi

echo ""
echo "=== All requested builds finished. Artifacts in $OUT_DIR ==="
ls -lh "$OUT_DIR"/Dialer_*.deb
