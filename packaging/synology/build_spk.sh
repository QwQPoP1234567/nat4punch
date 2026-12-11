#!/usr/bin/env bash
set -euo pipefail

# Build a Synology DSM 7.x SPK package for nat4punch.
# Usage: ./build_spk.sh <binary_path> <synology_arch: x86_64|armv8> <version> <output_spk_path>

BIN_PATH="${1:?binary path required}"
ARCH="${2:?arch required (x86_64 or armv8)}"
VERSION="${3:-0.1.0}"
OUT_SPK="${4:-nat4punch-synology-${ARCH}.spk}"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

PKG_DIR="$WORK_DIR/package"
SPK_DIR="$WORK_DIR/spk"
mkdir -p "$PKG_DIR/bin" "$PKG_DIR/ui" "$SPK_DIR/conf" "$SPK_DIR/scripts"

cp "$BIN_PATH" "$PKG_DIR/bin/nat4punch"
chmod 755 "$PKG_DIR/bin/nat4punch"

# DSM Desktop shortcut -> opens http://<NAS_IP>:17080 directly
cat > "$PKG_DIR/ui/config" <<'EOF'
{
  ".url": {
    "xyz.nat4punch.webui": {
      "title": "nat4punch 控制台",
      "desc": "多人 E2EE Mesh VPN & NAT4 激进打洞控制台",
      "icon": "images/icon_{0}.png",
      "type": "url",
      "protocol": "http",
      "port": "17080",
      "url": "/",
      "allUsers": false
    }
  }
}
EOF

# Generate crisp PNG icons (72x72 and 256x256) using Python stdlib only (zlib + struct)
python3 - "$SPK_DIR" "$PKG_DIR/ui/images" <<'PYEOF'
import os, struct, sys, zlib

spk_dir, ui_img_dir = sys.argv[1], sys.argv[2]
os.makedirs(ui_img_dir, exist_ok=True)

def make_png(size):
    rows = []
    cx = cy = size / 2.0
    r_outer = size * 0.44
    r_inner = size * 0.22
    for y in range(size):
        row = bytearray([0])
        for x in range(size):
            dx, dy = x - cx, y - cy
            d = (dx * dx + dy * dy) ** 0.5
            if d > r_outer:
                row.extend((0, 0, 0, 0))
            elif d > r_inner:
                # Modern blue gradient ring
                t = (x + y) / (2.0 * size)
                r = int(13 + 35 * t)
                g = int(110 + 70 * t)
                b = int(253 - 20 * t)
                row.extend((r, g, b, 255))
            else:
                # Bright cyan center node
                row.extend((74, 222, 128, 255))
        rows.append(bytes(row))
    raw = b"".join(rows)
    def chunk(tag, data):
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xffffffff)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")

for sz, name in [(72, "PACKAGE_ICON.PNG"), (256, "PACKAGE_ICON_256.PNG")]:
    data = make_png(sz)
    with open(os.path.join(spk_dir, name), "wb") as f:
        f.write(data)
    with open(os.path.join(ui_img_dir, f"icon_{sz}.png"), "wb") as f:
        f.write(data)
PYEOF

tar -C "$PKG_DIR" -czf "$SPK_DIR/package.tgz" .

cat > "$SPK_DIR/INFO" <<EOF
package="nat4punch"
version="${VERSION}-0001"
os_min_ver="7.0-40000"
description="ChaCha20-Poly1305 E2EE Multi-Peer Mesh VPN & Aggressive NAT4 Hole-Punching Tool with Web Dashboard (port 17080)."
arch="${ARCH}"
maintainer="nat4punch"
displayname="nat4punch"
dsmuidir="ui"
dsmappname="xyz.nat4punch.webui"
adminport="17080"
adminprotocol="http"
adminurl="/"
EOF

# DSM 7 privilege declaration (TUN creation requires root)
cat > "$SPK_DIR/conf/privilege" <<'EOF'
{
  "defaults": {
    "run-as": "root"
  }
}
EOF

cat > "$SPK_DIR/conf/resource" <<'EOF'
{}
EOF

cat > "$SPK_DIR/scripts/start-stop-status" <<'EOF'
#!/bin/sh

PACKAGE="nat4punch"
DNAME="nat4punch"
PKG_DIR="/var/packages/${PACKAGE}/target"
VAR_DIR="/var/packages/${PACKAGE}/var"
BIN="${PKG_DIR}/bin/nat4punch"
PID_FILE="${VAR_DIR}/nat4punch.pid"
LOG_FILE="${VAR_DIR}/service.log"

mkdir -p "${VAR_DIR}"

daemon_status() {
    if [ -f "${PID_FILE}" ]; then
        PID="$(cat "${PID_FILE}")"
        if [ -n "${PID}" ] && kill -0 "${PID}" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

case "$1" in
    start)
        if daemon_status; then
            echo "${DNAME} is already running"
            exit 0
        fi
        # Ensure /dev/net/tun exists on Synology DSM
        if [ ! -c /dev/net/tun ]; then
            mkdir -p /dev/net
            mknod /dev/net/tun c 10 200 2>/dev/null || true
            chmod 600 /dev/net/tun 2>/dev/null || true
        fi
        insmod /lib/modules/tun.ko 2>/dev/null || modprobe tun 2>/dev/null || true
        export NAT4PUNCH_DATA_DIR="${VAR_DIR}"
        nohup "${BIN}" web --web-bind 0.0.0.0:17080 >> "${LOG_FILE}" 2>&1 &
        echo $! > "${PID_FILE}"
        sleep 1
        exit 0
        ;;
    stop)
        if daemon_status; then
            PID="$(cat "${PID_FILE}")"
            kill "${PID}" 2>/dev/null || true
            sleep 1
            kill -9 "${PID}" 2>/dev/null || true
            rm -f "${PID_FILE}"
        fi
        exit 0
        ;;
    status)
        if daemon_status; then
            echo "${DNAME} is running"
            exit 0
        else
            echo "${DNAME} is stopped"
            exit 3
        fi
        ;;
    log)
        echo "${LOG_FILE}"
        exit 0
        ;;
    *)
        exit 1
        ;;
esac
EOF
chmod 755 "$SPK_DIR/scripts/start-stop-status"

for hook in postinst preuninst postuninst preupgrade postupgrade; do
    printf '#!/bin/sh\nexit 0\n' > "$SPK_DIR/scripts/$hook"
    chmod 755 "$SPK_DIR/scripts/$hook"
done

# Synology SPK is an uncompressed tar archive
mkdir -p "$(dirname "$OUT_SPK")"
tar -C "$SPK_DIR" -cf "$OUT_SPK" .
echo "Built Synology SPK: $OUT_SPK"
