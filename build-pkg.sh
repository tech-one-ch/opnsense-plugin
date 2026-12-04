#!/bin/sh
# Build the package (.pkg) of one plugin of this repository with the official OPNsense plugin tooling
# (Mk/plugins.mk of github.com/opnsense/plugins). Two ways:
#  - on Linux (default when SSH_CMD is not set), for plugins made of scripts only (PLUGIN_NO_ABI): needs bmake and
#    the FreeBSD pkg tool built for Linux (PKG=/path/to/pkg, see tools/build-pkg-tool.sh);
#  - on an OPNsense / FreeBSD host over SSH (SSH_CMD set): needs pkg and make there, and the plugin's dependencies
#    installed (os-squid for proxypolicies); only /tmp/opnsense-plugin-build is used there and removed at the end.
# Usage: ./build-pkg.sh www/proxypolicies                          -> dist/os-proxypolicies-<version>.pkg
#        SSH_CMD="ssh root@build-host" ./build-pkg.sh www/proxypolicies
#        PLUGINS_COMMIT / PLUGINS_SHA256: opnsense/plugins commit whose Mk/, Templates/ and Scripts/ are used and the
#          SHA-256 of its GitHub tarball (default: the commit of tag 26.7). These files run during the build and the
#          templates end up in the package scripts (root on the firewall): the download is refused if it differs.
#        MAKE_ARGS="PLUGIN_REVISION=1": extra make variables (e.g. a test build of an upgrade)
#        DEP_VERSION=0: version written for each dependency in the manifest of a Linux build (pkg resolves by name)
set -eu
PLUGIN="${1:?usage: $0 <category>/<plugin>, e.g. www/proxypolicies}"
SSH_CMD="${SSH_CMD:-}"
# tag 26.7 of github.com/opnsense/plugins
PLUGINS_COMMIT="${PLUGINS_COMMIT:-db3b854ab7e431061d911b887e6d7f1551b5a8f4}"
PLUGINS_SHA256="${PLUGINS_SHA256:-702f878456a2a3a50f8fc61f6ff0150794043b4bb3274e5f21eef39c36dbf28e}"
MAKE_ARGS="${MAKE_ARGS:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PLUGIN="${PLUGIN%/}"
[ -f "$HERE/$PLUGIN/Makefile" ] || { echo "no $PLUGIN/Makefile" >&2; exit 1; }
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/opnsense-plugins-$PLUGINS_COMMIT"
HASH="$(git -C "$HERE" rev-parse --short HEAD 2>/dev/null || echo unknown)"

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
if [ ! -d "$CACHE/Mk" ]; then
  curl -fsSL -o "$STAGE/plugins.tar.gz" "https://github.com/opnsense/plugins/archive/$PLUGINS_COMMIT.tar.gz"
  echo "$PLUGINS_SHA256  $STAGE/plugins.tar.gz" | sha256sum -c - > /dev/null || {
    echo "opnsense/plugins $PLUGINS_COMMIT: unexpected SHA-256 (PLUGINS_SHA256)" >&2; exit 1; }
  rm -rf "$CACHE.new"
  mkdir -p "$CACHE.new"
  tar -xzf "$STAGE/plugins.tar.gz" -C "$CACHE.new" --strip-components=1 \
    "plugins-$PLUGINS_COMMIT/Mk" "plugins-$PLUGINS_COMMIT/Templates" "plugins-$PLUGINS_COMMIT/Scripts"
  rm -rf "$CACHE"
  mv "$CACHE.new" "$CACHE"
fi
mkdir -p "$STAGE/tree/$PLUGIN" "$HERE/dist"
cp -R "$CACHE/Mk" "$CACHE/Templates" "$CACHE/Scripts" "$STAGE/tree/"
cp -R "$HERE/$PLUGIN/src" "$HERE/$PLUGIN/Makefile" "$HERE/$PLUGIN/pkg-descr" "$STAGE/tree/$PLUGIN/"
for f in "$HERE/$PLUGIN"/+*; do [ -f "$f" ] && cp "$f" "$STAGE/tree/$PLUGIN/"; done
find "$STAGE/tree" -name __pycache__ -type d -prune -exec rm -rf {} +

if [ -n "$SSH_CMD" ]; then
  BUILD=/tmp/opnsense-plugin-build
  tar -C "$STAGE/tree" -cf - . | $SSH_CMD "rm -rf $BUILD && mkdir -p $BUILD && tar -C $BUILD -xf - && \
    make -C $BUILD/$PLUGIN package PLUGIN_HASH=$HASH $MAKE_ARGS WRKDIR=$BUILD/work >&2 && \
    cd $BUILD/work/pkg && tar -cf - *.pkg; rc=\$?; rm -rf $BUILD; exit \$rc" | tar -C "$HERE/dist" -xf -
  ls -l "$HERE/dist"
  exit 0
fi

# --- Linux build: the plugins.mk targets install, metadata (scripts, manifest, description, plist), then pkg create
PKG="${PKG:-$(command -v pkg || true)}"
[ -n "$PKG" ] && [ -x "$PKG" ] || { echo "PKG: FreeBSD pkg tool not found (tools/build-pkg-tool.sh)" >&2; exit 1; }
command -v bmake > /dev/null || { echo "bmake not found (apt install bmake)" >&2; exit 1; }
DIR="$STAGE/tree/$PLUGIN"
# the Mk files are written for FreeBSD sh ("[ a == b ]"): run their commands with bash
printf '.SHELL: name=sh path=/bin/bash\n.include "Makefile"\n' > "$DIR/Makefile.linux"
MK="bmake -C $DIR -f Makefile.linux PLUGIN_ARCH=amd64 PLUGIN_PHP=${PLUGIN_PHP:-85} PLUGIN_PYTHON=${PLUGIN_PYTHON:-313} GIT=/nonexistent PLUGIN_HASH=$HASH PKG=$PKG $MAKE_ARGS"
[ -n "$($MK -V '${PLUGIN_NO_ABI}')" ] || { echo "$PLUGIN: not PLUGIN_NO_ABI (compiled parts?): build it on FreeBSD (SSH_CMD)" >&2; exit 1; }
if find "$DIR/src" -name '*.in' | grep -q .; then echo "$PLUGIN: *.in files need a FreeBSD build (BSD sed)" >&2; exit 1; fi
DEPS="$($MK -V '${PLUGIN_DEPENDS}')"
NAME="$($MK -V '${PLUGIN_PKGNAME}')"
VERSION="$($MK -V '${PLUGIN_PKGVERSION}')"
# BSD find for the Mk files: "find -s" (sorted) and "-depth N" differ in GNU find
mkdir -p "$STAGE/bin"
cp "$HERE/tools/bsd-find" "$STAGE/bin/find"
chmod 755 "$STAGE/bin/find"
WRK="$STAGE/work"
# (the recursive make calls of "metadata" use /bin/sh: hide its complaints about "[ a == b ]", harmless here)
PATH="$STAGE/bin:$PATH" $MK PLUGIN_DEPENDS= DESTDIR="$WRK" WRKSRC="$WRK" install > /dev/null
PATH="$STAGE/bin:$PATH" $MK PLUGIN_DEPENDS= DESTDIR="$WRK" WRKSRC="$WRK" metadata 2>&1 > /dev/null | \
  { grep -v 'unexpected operator' >&2 || true; }
# not a plugin (no "os-" prefix, e.g. techone-repo): no /usr/local/opnsense/version file. The firmware registers every
# package that has one as a configured plugin when it resyncs its plugin list (e.g. during an update on a box whose
# setup wizard never finished), and lists it under Plugins as "(missing)". The metadata stays in the manifest annotations.
case "$NAME" in
  os-*) ;;
  *) rm -f "$WRK/usr/local/opnsense/version/$($MK -V '${PLUGIN_NAME}')"
     grep -v '^/usr/local/opnsense/version/' "$WRK/plist" > "$WRK/plist.new" && mv "$WRK/plist.new" "$WRK/plist" ;;
esac
# dependencies: the manifest target asks the local pkg database (empty on Linux); write them here instead
awk 'BEGIN{skip=0} /^deps: \{$/{skip=1; next} skip && /^\}$/{skip=0; next} !skip' "$WRK/+MANIFEST" > "$WRK/+MANIFEST.new"
mv "$WRK/+MANIFEST.new" "$WRK/+MANIFEST"
if [ -n "$DEPS" ]; then
  { echo "deps: {"
    for d in $DEPS; do echo "  $d: { version: \"${DEP_VERSION:-0}\", origin: \"opnsense/$d\" }"; done
    echo "}"; } >> "$WRK/+MANIFEST"
fi
# files belong to root:wheel on the firewall (the Linux build user's group does not exist there)
{ echo "@owner root"; echo "@group wheel"; cat "$WRK/plist"; } > "$WRK/plist.new" && mv "$WRK/plist.new" "$WRK/plist"
"$PKG" create -m "$WRK" -r "$WRK" -p "$WRK/plist" -o "$HERE/dist" > /dev/null
ls -l "$HERE/dist/$NAME-$VERSION.pkg"
