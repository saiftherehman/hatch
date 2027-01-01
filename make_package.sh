#!/bin/bash
# Builds dist/hatch-<version>.tar.gz for other machines: program files + manual only,
# no personal notes, settings or keys. With the release key it also writes the signature
# (.sig) the Update button checks, and SHA256SUMS.
HERE="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
SIGN_KEY="${HATCH_SIGN_KEY:-$HOME/.config/hatch-release/key.pem}"   # ECDSA P-256, with passphrase
VER="$(cat "$HERE/VERSION")"
OUT="$HERE/dist"; PKG="$OUT/hatch"; TGZ="hatch-$VER.tar.gz"
rm -rf "$PKG" "$OUT/$TGZ.sig" "$OUT/SHA256SUMS"; mkdir -p "$PKG"
cp "$HERE"/{hatch.py,updater.py,hatch.sh,hatch_manual.sh,install.sh,uninstall.sh,VERSION,CHANGELOG.md,LICENSE} "$PKG/"
cp -a "$HERE/icons" "$HERE/gnome-extension" "$PKG/"
mkdir -p "$PKG/docs" && cp "$HERE/docs/manual.html" "$PKG/docs/"
cp "$HERE/README_INSTALL.md" "$PKG/README.md"
chmod +x "$PKG"/*.sh "$PKG/hatch.py"
tar -C "$OUT" --owner=0 --group=0 --numeric-owner -czf "$OUT/$TGZ" hatch
echo "Package: $OUT/$TGZ"
tar -tzf "$OUT/$TGZ"
if [ ! -f "$SIGN_KEY" ]; then
    echo "NOT SIGNED: no release key at $SIGN_KEY (set HATCH_SIGN_KEY). The Update button refuses it."
    exit 1
fi
openssl dgst -sha256 -sign "$SIGN_KEY" -out "$OUT/$TGZ.sig" "$OUT/$TGZ" || exit 1
# the signature must match the key built into updater.py
python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import updater
try:
    updater.verify(open(sys.argv[2], "rb").read(), open(sys.argv[2] + ".sig", "rb").read())
except updater.UpdateError as ex:
    sys.exit(str(ex))' \
    "$HERE" "$OUT/$TGZ" || { echo "The signature does not match PUBLIC_KEY in updater.py."; exit 1; }
(cd "$OUT" && sha256sum "$TGZ" "$TGZ.sig" > SHA256SUMS && cat SHA256SUMS)
echo "Upload $TGZ, $TGZ.sig and SHA256SUMS to the release v$VER."
