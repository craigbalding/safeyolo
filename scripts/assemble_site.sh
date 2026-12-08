#!/usr/bin/env bash
# Assemble the public site and the generated CLI reference into one Jekyll source:
#   website/  operator-authored pages, layouts and assets
#   site/     Dispatch publication tree (validated by `safeyolo dispatch check-site`)
# A path present in both trees is an error, so neither tree can silently
# replace the other's files.
set -euo pipefail
dest=${1:?usage: scripts/assemble_site.sh DESTINATION CLI_REFERENCE_HTML}
reference=${2:?supply HTML from safeyolo cli reference}
reference=$(realpath -e "$reference")
mkdir -p "$dest" && dest=$(cd "$dest" && pwd)
root=$(cd "$(dirname "$0")/.." && pwd)
rm -rf "$dest"
mkdir -p "$dest"
cp -R "$root/website/." "$dest/"
cd "$root/site"
while IFS= read -r -d '' file; do
  rel=${file#./}
  if [ -e "$dest/$rel" ]; then
    echo "assemble_site: $rel exists in both website/ and site/" >&2
    exit 1
  fi
  mkdir -p "$dest/$(dirname "$rel")"
  cp "$file" "$dest/$rel"
done < <(find . -type f -print0)

python3 "$root/scripts/site_reference.py" reference "$reference" "$dest/cli/index.html"
