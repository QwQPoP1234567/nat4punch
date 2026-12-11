#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "请使用 sudo 运行此安装脚本: sudo ./install.sh"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
install -m 755 "${SCRIPT_DIR}/nat4punch" /usr/local/bin/nat4punch
mkdir -p /var/lib/nat4punch

if command -v systemctl >/dev/null 2>&1; then
  install -m 644 "${SCRIPT_DIR}/nat4punch.service" /etc/systemd/system/nat4punch.service
  systemctl daemon-reload
  systemctl enable --now nat4punch
  echo ""
  echo "nat4punch 已安装并启动！"
  echo "  - 控制台地址: http://<本机IP>:17080"
  echo "  - 查看状态  : systemctl status nat4punch"
  echo "  - 命令行组网: sudo nat4punch up --room mynet --password <密码>"
else
  echo "nat4punch 已安装至 /usr/local/bin/nat4punch"
  echo "启动方式: sudo nat4punch web --web-bind 0.0.0.0:17080"
fi
