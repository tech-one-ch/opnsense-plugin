#!/bin/sh
# Build the FreeBSD package tool (pkg) for Linux, used to create the plugin packages and the signed repository
# without a FreeBSD machine. Debian / Ubuntu: needs build-essential, libarchive-dev, libbsd-dev, libssl-dev,
# zlib1g-dev, liblzma-dev, libbz2-dev, libzstd-dev, pkgconf, m4.
# Usage: tools/build-pkg-tool.sh [prefix]        (default prefix: $HOME/.cache/freebsd-pkg-<version>)
# Prints the path of the pkg binary.
set -eu
VERSION=2.9.4
SHA256=a565406cbf7e9290f2bb3c2fd3c1ada9084a8064241527c8f4a1fd98a894f118
PREFIX="${1:-${XDG_CACHE_HOME:-$HOME/.cache}/freebsd-pkg-$VERSION}"
if [ -x "$PREFIX/sbin/pkg" ]; then
  echo "$PREFIX/sbin/pkg"
  exit 0
fi
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
curl -fsSL -o "$WORK/pkg.tar.gz" "https://github.com/freebsd/pkg/archive/refs/tags/$VERSION.tar.gz"
echo "$SHA256  $WORK/pkg.tar.gz" | sha256sum -c - > /dev/null
tar -xzf "$WORK/pkg.tar.gz" -C "$WORK"
cd "$WORK/pkg-$VERSION"
./configure --prefix="$PREFIX" > "$WORK/configure.log" 2>&1 || { tail -20 "$WORK/configure.log" >&2; exit 1; }
make -j"$(nproc 2>/dev/null || echo 2)" > "$WORK/make.log" 2>&1 || { tail -20 "$WORK/make.log" >&2; exit 1; }
make install > /dev/null 2>&1
echo "$PREFIX/sbin/pkg"
