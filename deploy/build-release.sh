#!/usr/bin/env bash
# Build the release tarball used by `install.sh entry --release-url URL`.
#   deploy/build-release.sh [OUT_DIR]   -> OUT_DIR/cascade-<version>.tar.gz  (+ install.sh next to it)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-$ROOT/dist}
VER=$(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$ROOT/backend/cascade/__init__.py")

(cd "$ROOT/frontend" && npm ci --no-audit --no-fund && npm run build)

TMP=$(mktemp -d)
mkdir -p "$TMP/cascade/frontend"
cp -a "$ROOT/backend" "$ROOT/deploy" "$TMP/cascade/"
cp -a "$ROOT/frontend/dist" "$TMP/cascade/frontend/"
find "$TMP/cascade" -type d \( -name __pycache__ -o -name .pytest_cache \) -prune -exec rm -rf {} +
mkdir -p "$OUT"
tar -czf "$OUT/cascade-$VER.tar.gz" -C "$TMP" cascade
cp "$OUT/cascade-$VER.tar.gz" "$OUT/cascade.tar.gz"
cp "$ROOT/deploy/install.sh" "$OUT/install.sh"
rm -rf "$TMP"
echo "$OUT/cascade-$VER.tar.gz"
