#!/data/data/com.termux/files/usr/bin/bash
# Re-create the two native cores in app/src/main/jniLibs/arm64-v8a/.
# Requires: curl, unzip, git, go (Termux). Produces libxray.so + libdnstt.so.
set -euo pipefail
cd "$(dirname "$0")"
DEST=app/src/main/jniLibs/arm64-v8a
mkdir -p "$DEST" /data/data/com.termux/files/usr/tmp/bd-cores
TMP=/data/data/com.termux/files/usr/tmp/bd-cores

echo "[1/2] Xray-core v26.11.9 (official android arm64 build)"
curl -fsSL -o "$TMP/xray.zip" \
  https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-android-arm64-v8a.zip
rm -rf "$TMP/xray" && mkdir -p "$TMP/xray"
unzip -q -o "$TMP/xray.zip" -d "$TMP/xray"
install -m 755 "$TMP/xray/xray" "$DEST/libxray.so"

echo "[2/2] dnstt-client (built from upstream source)"
if [ ! -d "$TMP/dnstt-src/.git" ]; then
  git clone https://www.bamsoftware.com/git/dnstt.git "$TMP/dnstt-src"
fi
(cd "$TMP/dnstt-src" && CGO_ENABLED=0 GOOS=android GOARCH=arm64 \
  go build -trimpath -ldflags='-s -w' -o "$TMP/dnstt-client" ./dnstt-client)
install -m 755 "$TMP/dnstt-client" "$DEST/libdnstt.so"

sha256sum "$DEST/libxray.so" "$DEST/libdnstt.so"
