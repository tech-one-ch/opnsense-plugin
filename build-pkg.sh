#!/bin/sh
# Build the package of one plugin of this repository (.pkg) with the official OPNsense plugin tooling
# (Mk/plugins.mk of github.com/opnsense/plugins), on an OPNsense / FreeBSD host over SSH.
# The host needs pkg and make, and the plugin's dependencies installed (os-squid for proxypolicies).
# Usage: SSH_CMD="ssh root@build-host" ./build-pkg.sh www/proxypolicies     -> dist/os-<name>-<version>.pkg
#        PLUGINS_TAG=26.7 (default): opnsense/plugins tag whose Mk/, Templates/ and Scripts/ are used
#        MAKE_ARGS="PLUGIN_REVISION=1": extra make variables (e.g. a test build of an upgrade)
# Only /tmp/opnsense-plugin-build on the host is used (removed at the end); nothing is installed there.
set -eu
PLUGIN="${1:?usage: $0 <category>/<plugin>, e.g. www/proxypolicies}"
SSH_CMD="${SSH_CMD:?set SSH_CMD to the ssh command of the build host, e.g. SSH_CMD=\"ssh root@build-host\"}"
PLUGINS_TAG="${PLUGINS_TAG:-26.7}"
MAKE_ARGS="${MAKE_ARGS:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PLUGIN="${PLUGIN%/}"
[ -f "$HERE/$PLUGIN/Makefile" ] || { echo "no $PLUGIN/Makefile" >&2; exit 1; }
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/opnsense-plugins-$PLUGINS_TAG"
HASH="$(git -C "$HERE" rev-parse --short HEAD 2>/dev/null || echo unknown)"

if [ ! -d "$CACHE/Mk" ]; then
  mkdir -p "$CACHE"
  curl -fsSL "https://github.com/opnsense/plugins/archive/refs/tags/$PLUGINS_TAG.tar.gz" | \
    tar -xzf - -C "$CACHE" --strip-components=1 "plugins-$PLUGINS_TAG/Mk" "plugins-$PLUGINS_TAG/Templates" "plugins-$PLUGINS_TAG/Scripts"
fi
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/$PLUGIN"
cp -R "$CACHE/Mk" "$CACHE/Templates" "$CACHE/Scripts" "$STAGE/"
cp -R "$HERE/$PLUGIN/src" "$HERE/$PLUGIN/Makefile" "$HERE/$PLUGIN/pkg-descr" "$STAGE/$PLUGIN/"
for f in "$HERE/$PLUGIN"/+*; do [ -f "$f" ] && cp "$f" "$STAGE/$PLUGIN/"; done
find "$STAGE" -name __pycache__ -type d -prune -exec rm -rf {} +

mkdir -p "$HERE/dist"
BUILD=/tmp/opnsense-plugin-build
tar -C "$STAGE" -cf - . | $SSH_CMD "rm -rf $BUILD && mkdir -p $BUILD && tar -C $BUILD -xf - && \
  make -C $BUILD/$PLUGIN package PLUGIN_HASH=$HASH $MAKE_ARGS WRKDIR=$BUILD/work >&2 && \
  cd $BUILD/work/pkg && tar -cf - *.pkg; rc=\$?; rm -rf $BUILD; exit \$rc" | tar -C "$HERE/dist" -xf -
ls -l "$HERE/dist"
