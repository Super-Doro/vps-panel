#!/usr/bin/env bash
# 卸载脚本（会删除面板数据、配置与证书，请谨慎使用）
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "请使用 root 运行" >&2; exit 1; }
if [[ "${1:-}" != "--yes" ]]; then
    read -r -p "将停止并删除 vps-panel / vps-proxy / vps-relay 及相关数据，确认？[y/N] " answer
    [[ "$answer" == "y" || "$answer" == "Y" ]] || exit 0
fi

systemctl disable --now vps-panel.service vps-proxy.service vps-relay.service \
    vps-proxy-config.path vps-proxy-config.service vps-rules.timer vps-rules.service \
    vps-acme.timer vps-acme.service 2>/dev/null || true

rm -f /etc/systemd/system/vps-panel.service /etc/systemd/system/vps-proxy.service \
    /etc/systemd/system/vps-relay.service /etc/systemd/system/vps-proxy-config.path \
    /etc/systemd/system/vps-proxy-config.service /etc/systemd/system/vps-rules.service \
    /etc/systemd/system/vps-rules.timer /etc/systemd/system/vps-acme.service \
    /etc/systemd/system/vps-acme.timer
rm -f /etc/polkit-1/rules.d/50-vps-rules-sync.rules
systemctl daemon-reload

rm -rf /opt/vps-stack /etc/vps-stack /var/lib/vps-panel /var/lib/vps-rules /var/lib/vps-acme-sh
userdel vps-panel 2>/dev/null || true
userdel vps-rules 2>/dev/null || true

echo "已卸载。HAProxy 配置与证书文件（/etc/haproxy/haproxy.cfg）未删除，如需还原请手动处理。"
