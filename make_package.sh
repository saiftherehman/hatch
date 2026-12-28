#!/bin/bash
# Builds dist/hatch-<version>.tar.gz for other machines: program files + manual only,
# no personal notes, settings or keys.
HERE="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
VER="$(cat "$HERE/VERSION")"
OUT="$HERE/dist"; PKG="$OUT/hatch"
rm -rf "$PKG"; mkdir -p "$PKG"
cp "$HERE"/{hatch.py,hatch.sh,hatch_manual.sh,install.sh,uninstall.sh,VERSION,CHANGELOG.md,LICENSE} "$PKG/"
cp -a "$HERE/icons" "$HERE/gnome-extension" "$PKG/"
mkdir -p "$PKG/docs" && cp "$HERE/docs/manual.html" "$PKG/docs/"
cp "$HERE/README_INSTALL.md" "$PKG/README.md"
chmod +x "$PKG"/*.sh "$PKG/hatch.py"
tar -C "$OUT" --owner=0 --group=0 --numeric-owner -czf "$OUT/hatch-$VER.tar.gz" hatch
echo "Package: $OUT/hatch-$VER.tar.gz"
tar -tzf "$OUT/hatch-$VER.tar.gz"
