#!/bin/sh
# Create the GitHub release of every package of a published repository that has none yet (run by the publishing
# workflow once the repository is deployed). One release per package version:
#   tag      <plugin name without "os-">-v<version>, e.g. proxypolicies-v0.4.2, techone-repo-v0.2.0
#   title    the CHANGELOG.md section title and the version, e.g. "Proxy Policies 0.4.2"
#   notes    the CHANGELOG.md entry of that version
#   assets   the package and its SHA-256 checksum
# A release that exists is never changed. No release is marked "Latest": versions 0.x are published as
# pre-releases (not finished products; GitHub would otherwise label the newest release "Latest" by itself).
# Usage: GH_TOKEN=... PKG=/path/to/pkg tools/release.sh <directory with the .pkg files> <commit>
set -eu
DIR="${1:?usage: $0 <directory with the .pkg files> <commit>}"
COMMIT="${2:?usage: $0 <directory with the .pkg files> <commit>}"
PKG="${PKG:?PKG: path of the FreeBSD pkg tool}"
HERE="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

for f in "$DIR"/*.pkg; do
  name="$("$PKG" query -F "$f" '%n')"
  version="$("$PKG" query -F "$f" '%v')"
  tag="${name#os-}-v$version"
  if gh release view "$tag" > /dev/null 2>&1; then
    echo "$tag: exists"
    continue
  fi
  # CHANGELOG.md: "## <Title> (`<package>`)" then "### <version> (<date>)"
  title="$(sed -n "s/^## \(.*\) (\`$name\`)\$/\1/p" "$HERE/CHANGELOG.md" | head -1)"
  [ -n "$title" ] || title="$name"
  awk -v pkg="\`$name\`" -v ver="$version" '
    /^## / { insec = (index($0, "(" pkg ")") > 0); inver = 0; next }
    insec && /^### / { inver = ($2 == ver); next }
    insec && inver { print }' "$HERE/CHANGELOG.md" > "$WORK/notes.md"
  [ -s "$WORK/notes.md" ] || echo "See CHANGELOG.md." > "$WORK/notes.md"
  {
    echo
    echo "Install: add the Tech-One repository once (\`pkg add https://opnsense-pkg.tech-one.ch/techone-repo.pkg\`),"
    echo "then System > Firmware > Plugins. The attached package can also be installed with \`pkg add\`."
  } >> "$WORK/notes.md"
  cp "$f" "$WORK/"
  (cd "$WORK" && sha256sum "$(basename "$f")" > "$(basename "$f").sha256")
  pre=""
  case "$version" in 0.*) pre="--prerelease" ;; esac
  # shellcheck disable=SC2086
  gh release create "$tag" "$WORK/$(basename "$f")" "$WORK/$(basename "$f").sha256" \
    --target "$COMMIT" --title "$title $version" --notes-file "$WORK/notes.md" --latest=false $pre
  rm -f "$WORK/$(basename "$f")" "$WORK/$(basename "$f").sha256"
  echo "$tag: created"
done
