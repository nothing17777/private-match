#!/bin/sh
# Only needed where libsodium is not packaged. Downloads the official release,
# checks its SHA-256, and builds it inside third_party/ (nothing is installed).
set -eu
VERSION=1.0.23
# This archive's minisign signature was checked against the key published at
# https://doc.libsodium.org/installation before the hash was pinned here.
SHA256=7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4
ROOT=$(cd "$(dirname "$0")/.." && pwd)/third_party
mkdir -p "$ROOT/download" "$ROOT/src"
cd "$ROOT/download"
[ -f "libsodium-$VERSION.tar.gz" ] ||
    curl -sSfL --proto '=https' -O "https://download.libsodium.org/libsodium/releases/libsodium-$VERSION.tar.gz"
echo "$SHA256  libsodium-$VERSION.tar.gz" | shasum -a 256 -c -
cd "$ROOT/src"
tar xzf "$ROOT/download/libsodium-$VERSION.tar.gz"
cd "libsodium-$VERSION"
./configure --prefix="$ROOT/sodium" --disable-shared
make -j4
make -j4 check
make install
