#!/bin/sh
# Create the GitHub release of every package of a published repository that has none yet (run by the publishing
# workflow once the repository is deployed). One release per package version:
#   tag      <plugin name without "os-">-v<version>, e.g. proxypolicies-v0.4.2, techone-repo-v0.2.0
#   title    the CHANGELOG.md section title and the version, e.g. "Proxy Policies 0.4.2"
#   notes    the CHANGELOG.md entry of that version
#   assets   the package and its SHA-256 checksum
# A release that exists is never changed. Never a pre-release. "Latest" = the newest release of a PLUGIN (os-*):
# a plugin release is created with --latest=true, the repository bootstrap (techone-repo) with --latest=false, which
# leaves the "Latest" mark on the plugin release that has it (GitHub keeps an explicit "Latest" until another
# release is marked).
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
    insec && inver { print }' "$HERE/CHANGELOG.md" | \
    awk '/^  +[^ -]/ && n { sub(/^ +/, ""); buf = buf " " $0; next } { if (n) print buf; buf = $0; n = 1 }
      END { if (n) print buf }' > "$WORK/notes.md"
  [ -s "$WORK/notes.md" ] || echo "See CHANGELOG.md." > "$WORK/notes.md"
  {
    echo
    echo "Install: add the Tech-One repository once (\`pkg add https://opnsense-pkg.tech-one.ch/techone-repo.pkg\`),"
    echo "then System > Firmware > Plugins. The attached package can also be installed with \`pkg add\`."
  } >> "$WORK/notes.md"
  cp "$f" "$WORK/"
  (cd "$WORK" && sha256sum "$(basename "$f")" > "$(basename "$f").sha256")
  case "$name" in os-*) latest=true ;; *) latest=false ;; esac
  gh release create "$tag" "$WORK/$(basename "$f")" "$WORK/$(basename "$f").sha256" \
    --target "$COMMIT" --title "$title $version" --notes-file "$WORK/notes.md" --latest="$latest"
  rm -f "$WORK/$(basename "$f")" "$WORK/$(basename "$f").sha256"
  echo "$tag: created"
done
