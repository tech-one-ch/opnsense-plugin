#!/bin/sh
# Build every plugin of this repository (Linux build, see build-pkg.sh), create the signed package repository and
# the web site published on GitHub Pages:
#   public/repo/                 pkg repository (All/*.pkg, meta.conf, packagesite.pkg, data.pkg), signed
#   public/techone-repo.pkg      bootstrap package (repository configuration + key fingerprints), stable name
#   public/index.html            install instructions
# Usage: PKG=/path/to/pkg PKG_SIGNING_KEY_FILE=/path/to/key tools/build-repo.sh [output-dir]
#        UNSIGNED=1 tools/build-repo.sh       build without signature (a test build, or the first half of a publication)
#        SIGN_ONLY=1 PKG_SIGNING_KEY_FILE=... tools/build-repo.sh <output-dir>
#                                             second half: signs the catalogue of an unsigned build. Nothing is built
#                                             and no third-party build file runs: only pkg and tools/sign.sh see the key.
set -eu
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$HERE/public}"
PKG="${PKG:?PKG: path of the FreeBSD pkg tool (tools/build-pkg-tool.sh)}"
FPDIR="$HERE/vendor/techone-repo/src/etc/pkg/fingerprints/TechOne"
TRUSTED="$FPDIR/trusted"
REVOKED="$FPDIR/revoked"
export PKG
if [ -n "${SIGN_ONLY:-}" ] && [ -n "${UNSIGNED:-}" ]; then echo "SIGN_ONLY and UNSIGNED exclude each other" >&2; exit 1; fi
# the output directory is deleted and rebuilt: only a new directory, an empty one or a previous output
case "$OUT" in /*) ;; *) OUT="$PWD/$OUT" ;; esac
if [ -e "$OUT" ] && [ ! -d "$OUT/repo/All" ] && [ -n "$(ls -A "$OUT" 2> /dev/null || echo x)" ]; then
  echo "$OUT: exists and is not a previous output of this script (no repo/All): not touched" >&2; exit 1
fi

# 1. trust: the signing key must be one of the keys the bootstrap package trusts
if [ -z "${UNSIGNED:-}" ]; then
  KEY="${PKG_SIGNING_KEY_FILE:?PKG_SIGNING_KEY_FILE: path of the private signing key (or UNSIGNED=1)}"
  FP="$(openssl rsa -in "$KEY" -pubout 2> /dev/null | sha256sum | cut -d' ' -f1)"
  [ "$FP" != "$(printf '' | sha256sum | cut -d' ' -f1)" ] || { echo "$KEY: not a private RSA key" >&2; exit 1; }
  grep -qs "\"$FP\"" "$TRUSTED"/* || {
    echo "the signing key (fingerprint $FP) is not trusted by vendor/techone-repo: tools/add-key.sh" >&2; exit 1; }
  if grep -qs "\"$FP\"" "$REVOKED"/*; then
    echo "the signing key (fingerprint $FP) is revoked in vendor/techone-repo" >&2; exit 1
  fi
fi
# every public key of keys/ is trusted or revoked, and every fingerprint has its public key in keys/
PUBS=""
for pub in "$HERE"/keys/*.pub; do
  [ -f "$pub" ] || continue
  fp="$(sha256sum "$pub" | cut -d' ' -f1)"
  PUBS="$PUBS $fp"
  grep -qs "\"$fp\"" "$TRUSTED"/* "$REVOKED"/* || {
    echo "keys/$(basename "$pub"): no fingerprint in vendor/techone-repo" >&2; exit 1; }
done
for t in "$TRUSTED"/* "$REVOKED"/*; do
  [ -f "$t" ] || continue
  fp="$(sed -n 's/^fingerprint: "\(.*\)"/\1/p' "$t")"
  case "$fp" in
    "") echo "${t#"$HERE"/}: no fingerprint" >&2; exit 1 ;;
  esac
  case " $PUBS " in
    *" $fp "*) ;;
    *) echo "${t#"$HERE"/}: no public key with this fingerprint in keys/" >&2; exit 1 ;;
  esac
  case "$t" in
    "$TRUSTED"/*) if grep -qs "\"$fp\"" "$REVOKED"/*; then
        echo "${t#"$HERE"/}: this fingerprint is also in revoked/" >&2; exit 1
      fi ;;
  esac
done

# 2. packages of every plugin (<category>/<plugin>/Makefile)
if [ -n "${SIGN_ONLY:-}" ]; then
  ls "$OUT"/repo/All/*.pkg > /dev/null 2>&1 || { echo "$OUT/repo/All: no package to sign (UNSIGNED=1 build first)" >&2; exit 1; }
  # the catalogue is created again from the packages
  find "$OUT/repo" -mindepth 1 -maxdepth 1 ! -name All -exec rm -rf {} +
else
  rm -rf "$OUT" "$HERE/dist"
  mkdir -p "$OUT/repo/All"
  for mk in "$HERE"/*/*/Makefile; do
    dir="$(dirname "$mk")"
    plugin="${dir#"$HERE"/}"
    [ -d "$dir/src" ] || continue
    echo ">>> $plugin"
    "$HERE/build-pkg.sh" "$plugin" > /dev/null
  done
  mv "$HERE"/dist/*.pkg "$OUT/repo/All/"
  rmdir "$HERE/dist"
fi

# 3. repository catalogue, signed (the private key is only read by tools/sign.sh)
if [ -n "${UNSIGNED:-}" ]; then
  "$PKG" repo -q "$OUT/repo"
else
  PKG_SIGNING_KEY_FILE="$KEY" "$PKG" repo -q "$OUT/repo" signing_command: "$HERE/tools/sign.sh"
fi

# 4. bootstrap package under a stable name, web page
cp "$OUT"/repo/All/techone-repo-*.pkg "$OUT/techone-repo.pkg"
touch "$OUT/.nojekyll"
{
  cat <<'EOF'
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tech-One OPNsense plugins</title>
<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:2em auto;padding:0 16px;line-height:1.5;color:#222}
code,pre{background:#f3f3f3;border-radius:4px}pre{padding:10px;overflow-x:auto}td,th{padding:4px 10px 4px 0;text-align:left}</style>
</head><body>
<h1>Tech-One OPNsense plugins</h1>
<p>Signed package repository of <a href="https://github.com/tech-one-ch/opnsense-plugin">tech-one-ch/opnsense-plugin</a>.
Not an official OPNsense repository.</p>
<h2>Add the repository (once per firewall)</h2>
<p>As root on the firewall (console or SSH):</p>
<pre>pkg add https://opnsense-pkg.tech-one.ch/techone-repo.pkg && pkg update -f -r TechOne && pkg install -fy -r TechOne techone-repo</pre>
<p>1. <code>pkg add</code> installs the bootstrap package (repository configuration and signing key fingerprints),
downloaded over HTTPS without a signature check. 2. <code>pkg update -f -r TechOne</code> downloads the repository
catalogue and checks its signature: an error here means the repository cannot be used. 3. <code>pkg install -fy -r
TechOne techone-repo</code> installs the same package again from the signed repository (verified, and shown as coming
from TechOne instead of "unknown-repository"). The third command is optional.</p>
<p>To remove the repository later: <code>pkg delete techone-repo</code> (it is listed under Packages, not Plugins).</p>
<p>Then in <b>System &gt; Firmware &gt; Plugins</b>: check for updates, the plugins below are listed and can be installed
and updated from there.</p>
<h2>Packages</h2>
<table><tr><th>Package</th><th>Version</th><th>Description</th></tr>
EOF
  for f in "$OUT"/repo/All/*.pkg; do
    "$PKG" query -F "$f" '%n\t%v\t%c' | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g' | \
      awk -F '\t' '{ printf "<tr><td>%s</td><td>%s</td><td>%s</td></tr>\n", $1, $2, $3 }'
  done
  echo '</table>'
  echo '<h2>Signing keys (SHA-256 fingerprints)</h2><ul>'
  for t in "$TRUSTED"/*; do
    [ -f "$t" ] && printf '<li>%s: <code>%s</code></li>\n' "$(basename "$t")" "$(sed -n 's/^fingerprint: "\(.*\)"/\1/p' "$t")"
  done
  echo '</ul></body></html>'
} > "$OUT/index.html"
ls -l "$OUT" "$OUT/repo/All"
