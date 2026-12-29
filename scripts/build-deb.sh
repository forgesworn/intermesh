#!/bin/sh
set -eu

if [ "$#" -ne 4 ]; then
  echo "usage: $0 <version> <deb_arch: amd64|arm64> <binary_path> <output_dir>" >&2
  exit 2
fi

VERSION=$1
DEB_ARCH=$2
BIN_PATH=$3
OUT_DIR=$4

case "$DEB_ARCH" in
  amd64|arm64) ;;
  *)
    echo "unsupported Debian architecture: $DEB_ARCH (expected amd64 or arm64)" >&2
    exit 2
    ;;
esac

if [ ! -f "$BIN_PATH" ]; then
  echo "binary not found: $BIN_PATH" >&2
  exit 2
fi

STAGE=$(mktemp -d)
cleanup() {
  rm -rf "$STAGE"
}
trap cleanup EXIT

install -d -m 0755 \
  "$STAGE/DEBIAN" \
  "$STAGE/usr/bin" \
  "$STAGE/lib/systemd/system" \
  "$STAGE/usr/share/doc/intermesh/examples"

install -m 0755 "$BIN_PATH" "$STAGE/usr/bin/intermesh"
sed 's|ExecStart=/usr/local/bin/intermesh|ExecStart=/usr/bin/intermesh|' \
  deploy/intermesh.service > "$STAGE/lib/systemd/system/intermesh.service"
grep -q '^ExecStart=/usr/bin/intermesh ' "$STAGE/lib/systemd/system/intermesh.service"
chmod 0644 "$STAGE/lib/systemd/system/intermesh.service"

install -m 0644 README.md THIRD_PARTY_NOTICES.md llms.txt "$STAGE/usr/share/doc/intermesh/"
install -m 0644 LICENSE "$STAGE/usr/share/doc/intermesh/copyright"
install -m 0644 examples/*.toml "$STAGE/usr/share/doc/intermesh/examples/"

INSTALLED_SIZE=$(du -sk "$STAGE" | awk '{print $1}')

cat > "$STAGE/DEBIAN/control" <<EOF
Package: intermesh
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${DEB_ARCH}
Maintainer: TheCryptoDonkey <TheCryptoDonkey@users.noreply.github.com>
Homepage: https://forgesworn.dev
Installed-Size: ${INSTALLED_SIZE}
Depends: libc6 (>= 2.36)
Description: Clean-room MIT bridge for Meshtastic, MeshCore, Nostr, and KithMoot
 intermesh bridges stock Meshtastic and MeshCore LoRa radios locally over USB
 serial or TCP and across distances using end-to-end encrypted NIP-17/44 Nostr
 direct messages, nsec-tree persona identities, Wok NIP-42 private relays,
 and KithMoot stdio rooms.
EOF
chmod 0644 "$STAGE/DEBIAN/control"

mkdir -p "$OUT_DIR"
DEB_FILE="${OUT_DIR}/intermesh_${VERSION}_${DEB_ARCH}.deb"
dpkg-deb -Zxz --root-owner-group --build "$STAGE" "$DEB_FILE"
dpkg-deb --info "$DEB_FILE"
dpkg-deb --contents "$DEB_FILE"
