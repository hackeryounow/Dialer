#!/usr/bin/env bash
# Phase 1: build persistent system + Python dependency images per Ubuntu release.
# Usage: bash packaging/build_deps_images.sh [20.04] [22.04]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ "$#" -gt 0 ]; then
  VERSIONS=("$@")
else
  VERSIONS=("20.04" "22.04")
fi

for VER in "${VERSIONS[@]}"; do
  SYSTEM_IMAGE="dialer-system:ubuntu$VER"
  DEPS_IMAGE="dialer-deps:ubuntu$VER"

  if [ "${REBUILD:-0}" = "1" ] || ! docker image inspect "$SYSTEM_IMAGE" >/dev/null 2>&1; then
    echo "=== Building system dependency image $SYSTEM_IMAGE ==="
    DOCKER_BUILDKIT=0 docker build \
      --build-arg "UBUNTU_VERSION=$VER" \
      --build-arg "USE_CN_MIRROR=${USE_CN_MIRROR:-1}" \
      -t "$SYSTEM_IMAGE" \
      -f "$REPO_ROOT/packaging/Dockerfile.system" \
      "$REPO_ROOT"
  fi

  if [ "${REBUILD:-0}" = "1" ] || ! docker image inspect "$DEPS_IMAGE" >/dev/null 2>&1; then
    echo "=== Building complete dependency image $DEPS_IMAGE ==="
    DOCKER_BUILDKIT=0 docker build \
      --build-arg "BASE_IMAGE=$SYSTEM_IMAGE" \
      -t "$DEPS_IMAGE" \
      -f "$REPO_ROOT/packaging/Dockerfile.builder" \
      "$REPO_ROOT"
  fi

  echo "=== Verifying $DEPS_IMAGE ==="
  docker run --rm "$DEPS_IMAGE" bash -lc '
    set -e
    test -x /opt/dialer-venv/bin/python3
    python3 --version
    /opt/dialer-venv/bin/python3 -c "import gi; gi.require_version(\"Gst\", \"1.0\"); from gi.repository import Gst; import sctp, pycrate_mobile, pycrate_asn1rt, CryptoMobile, fastapi, uvicorn; print(\"dependency image OK; GStreamer\", \".\".join(map(str, Gst.version())))"
  '
done

echo "=== Dependency images ready ==="
docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}' | grep -E '^dialer-(system|deps):ubuntu(20\.04|22\.04) ' || true
