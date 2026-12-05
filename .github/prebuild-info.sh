#!/bin/sh
# Run after `npm run prebuildify`, from the repository root.
#
# Checks that the prebuild for the current platform loads and reports the Lasso
# version it was compiled against, then writes prebuilds/<target>/build-info.json
# so the published package records what each binary was built with.
set -eu

target="$(node -p 'process.platform + "-" + process.arch')"
dir="prebuilds/$target"
binary="$dir/lasso.js.node"

if [ ! -f "$binary" ]; then
  echo "No prebuild found at $binary" >&2
  exit 1
fi

lasso="$(pkg-config --modversion lasso)"
loaded="$(node -p "require('./$binary').checkVersion()")"
if [ "$loaded" != "$lasso" ]; then
  echo "Prebuild reports Lasso $loaded, pkg-config reports $lasso" >&2
  exit 1
fi

if [ -r /etc/os-release ]; then
  system="$(. /etc/os-release && echo "$PRETTY_NAME")"
  liblasso="$(readelf -d "$binary" | sed -n 's/.*\[\(liblasso[^]]*\)\].*/\1/p')"
else
  system="macOS $(sw_vers -productVersion)"
  liblasso="$(otool -L "$binary" | awk '/liblasso/ { print $1 }')"
fi

version() {
  pkg-config --modversion "$1" 2>/dev/null || echo unknown
}

cat > "$dir/build-info.json" <<EOF
{
  "target": "$target",
  "lasso": "$lasso",
  "liblasso": "$liblasso",
  "libxml2": "$(version libxml-2.0)",
  "xmlsec1": "$(version xmlsec1)",
  "glib": "$(version glib-2.0)",
  "builtOn": "$system",
  "node": "$(node -v)"
}
EOF

cat "$dir/build-info.json"
