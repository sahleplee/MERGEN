#!/bin/sh
set -eu

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
VERSION="0.1.0-pilot"
ARCH="linux-x86_64"
PKG_NAME="mergen-${VERSION}-${ARCH}"
TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
DIST_DIR="${REPO_ROOT}/dist"
STAGE_DIR="${DIST_DIR}/${PKG_NAME}"
TARBALL="${DIST_DIR}/${PKG_NAME}.tar.gz"

cd "$REPO_ROOT"
cargo +1.100.0 build --release --locked

rm -rf "$STAGE_DIR" "$TARBALL" "${TARBALL}.sha256"
mkdir -p "$STAGE_DIR/bin" "$STAGE_DIR/config" "$STAGE_DIR/docs"

cp "${TARGET_DIR}/release/mergen" "$STAGE_DIR/bin/mergen"
chmod 755 "$STAGE_DIR/bin/mergen"

for file in \
    config/tool-compatibility.toml \
    config/web-small.txt \
    config/web-small.provenance.md \
    config/SECLISTS-LICENSE.txt \
    docs/usage.md \
    docs/licenses.md \
    docs/example-report.json \
    README.md
do
    cp "$file" "$STAGE_DIR/$file"
done

(
    cd "$STAGE_DIR"
    find . -type f ! -name SHA256SUMS | sort | sed 's|^\./||' | xargs sha256sum > SHA256SUMS
    sha256sum -c SHA256SUMS
)

tar -C "$DIST_DIR" -czf "$TARBALL" "$PKG_NAME"
(
    cd "$DIST_DIR"
    sha256sum "${PKG_NAME}.tar.gz" > "${PKG_NAME}.tar.gz.sha256"
    sha256sum -c "${PKG_NAME}.tar.gz.sha256"
)

rm -rf "$STAGE_DIR"
echo "Packaged: $TARBALL"
