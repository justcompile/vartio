#!/bin/sh
# Builds the docs site into <folder>/vartio and checks its links. Needs hugo, go and lychee.
# To work on the pages with a live preview instead, run: hugo server --source docs
set -eu

out=$(mkdir -p "${1:?usage: build.sh <folder>}" && cd "$1" && pwd)
cd "$(dirname "$0")"

hugo --minify --cleanDestinationDir --panicOnWarning --destination "$out/vartio"

# The site lives under /vartio/, so links are resolved from the folder above it. Only links to the site itself are
# checked, as other people's sites would make this fail at random.
lychee --offline --include-fragments --no-progress --root-dir "$out" \
  --remap "https://justcompile.github.io/vartio file://$out/vartio" \
  --index-files index.html \
  "$out/vartio/**/*.html" ../README.md

# Visitors' browsers should only ever talk to the site itself
if grep -rlE '<(script|img|iframe|source)[^>]* src="?(https?:)?//|<link[^>]*rel="?(stylesheet|preconnect|preload|icon)[^>]*href="?(https?:)?//[^j]' "$out/vartio" --include='*.html'; then
  echo "These pages load something from another site" >&2
  exit 1
fi
