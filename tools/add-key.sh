#!/bin/sh
# Trust a new repository signing key: copies its PUBLIC key to keys/<name>.pub and writes its fingerprint into the
# bootstrap package (vendor/techone-repo). Bump PLUGIN_VERSION of vendor/techone-repo afterwards.
# Usage: tools/add-key.sh <name> <public-key.pem>     e.g. tools/add-key.sh tech-one-2026 /tmp/signing.pub
set -eu
NAME="${1:?usage: $0 <name> <public-key.pem>}"
PUB="${2:?usage: $0 <name> <public-key.pem>}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
openssl pkey -pubin -in "$PUB" -noout 2> /dev/null || { echo "$PUB: not a public key" >&2; exit 1; }
if grep -q PRIVATE "$PUB"; then echo "$PUB: this is a PRIVATE key, give the public one" >&2; exit 1; fi
cp "$PUB" "$HERE/keys/$NAME.pub"
FP="$(sha256sum "$HERE/keys/$NAME.pub" | cut -d' ' -f1)"
printf 'function: "sha256"\nfingerprint: "%s"\n' "$FP" > "$HERE/vendor/techone-repo/src/etc/pkg/fingerprints/TechOne/trusted/$NAME"
echo "$NAME: $FP"
