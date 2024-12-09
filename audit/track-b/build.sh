#!/bin/sh
# Fetch pinned TinyXML2 and build the Track B harness with ASan/UBSan.
# Network is needed only for the first fetch; everything lands in
# build/track-b/ (gitignored). The pinned commit is verified, so a
# moved tag fails loudly instead of silently changing the target.
set -eu
cd "$(dirname "$0")/../.."
OUT=build/track-b
SRC=$OUT/tinyxml2
TAG=11.0.0
COMMIT=9148bdf719e997d1f474be6bcc7943881046dba1
mkdir -p "$OUT"
if [ ! -d "$SRC/.git" ]; then
    git clone --quiet --depth 1 --branch "$TAG" \
        https://github.com/leethomason/tinyxml2.git "$SRC"
fi
ACTUAL=$(git -C "$SRC" rev-parse HEAD)
if [ "$ACTUAL" != "$COMMIT" ]; then
    echo "pinned commit mismatch: got $ACTUAL want $COMMIT" >&2
    exit 1
fi
CXX=${CXX:-g++}
"$CXX" -g -O1 -std=c++11 -Wall -Wextra -fno-omit-frame-pointer \
    -fsanitize=address,undefined -fno-sanitize-recover=all \
    -I"$SRC" audit/track-b/harness.cpp "$SRC/tinyxml2.cpp" \
    -o "$OUT/harness"
# Seed corpus: upstream test resources (zlib-style license, see
# SEED_PROVENANCE.md) plus this repo's own small seeds.
mkdir -p "$OUT/seeds"
cp "$SRC"/resources/*.xml "$OUT/seeds/"
cp audit/track-b/seeds/*.xml "$OUT/seeds/"
# Smoke: every seed must run clean through the harness.
for f in "$OUT"/seeds/*.xml; do "$OUT/harness" "$f"; done
echo "built $OUT/harness against TinyXML2 $TAG ($COMMIT); seeds smoke-tested"
