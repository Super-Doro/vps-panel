#!/usr/bin/env bash
# VPS 面板一键安装脚本（Ubuntu 24.04 / Debian 12）
# 用法：sudo bash install.sh <服务器公网IP> [网卡名]
set -euo pipefail

SING_BOX_VERSION="${SING_BOX_VERSION:-1.14.11}"
ACME_VERSION="${ACME_VERSION:-3.1.8}"
REALITY_SERVER="${REALITY_SERVER:-www.microsoft.com}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[1;34m[信息]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[警告]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[错误]\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || fail "请使用 root 运行：sudo bash install.sh <服务器公网IP>"
[[ $# -ge 1 ]] || fail "用法：sudo bash install.sh <服务器公网IP> [网卡名]"
PUBLIC_IP="$1"
[[ "$PUBLIC_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || fail "公网 IP 格式不正确：$PUBLIC_IP"

NIC="${2:-}"
if [[ -z "$NIC" ]]; then
    NIC="$(ip -o -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
fi
[[ -n "$NIC" && -d "/sys/class/net/$NIC" ]] || fail "无法自动识别网卡，请手动指定：sudo bash install.sh $PUBLIC_IP <网卡名>"

if [[ -r /etc/os-release ]]; then . /etc/os-release; fi
case "${ID:-}" in
    ubuntu|debian) ;;
    *) warn "仅在 Ubuntu 24.04 / Debian 12 上验证过，当前系统：${PRETTY_NAME:-unknown}" ;;
esac
command -v systemctl >/dev/null || fail "需要 systemd"

info "安装依赖（haproxy / vnstat / python3-qrcode 等）"
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
    haproxy vnstat python3 python3-qrcode openssl curl ca-certificates tar gzip xz-utils iproute2 polkitd socat

python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
    || fail "需要 Python 3.11 及以上版本（Ubuntu 24.04 / Debian 12 自带）"

info "创建服务账号与目录"
getent group vps-panel >/dev/null || groupadd --system vps-panel
getent passwd vps-panel >/dev/null || useradd --system --gid vps-panel --no-create-home --shell /usr/sbin/nologin vps-panel
getent group vps-rules >/dev/null || groupadd --system vps-rules
getent passwd vps-rules >/dev/null || useradd --system --gid vps-rules --no-create-home --shell /usr/sbin/nologin vps-rules

systemctl stop vps-panel.service vps-proxy.service vps-relay.service 2>/dev/null || true

install -d -m 755 /opt/vps-stack /opt/vps-stack/web
install -d -m 750 -o root -g vps-panel /etc/vps-stack /etc/vps-stack/tls
install -d -m 700 -o vps-panel -g vps-panel /var/lib/vps-panel
install -d -m 755 -o vps-rules -g vps-rules /var/lib/vps-rules
install -d -m 700 /var/lib/vps-acme-sh

info "部署程序文件"
install -m 644 "$SCRIPT_DIR/opt/vps-stack/panel.py" /opt/vps-stack/panel.py
install -m 755 "$SCRIPT_DIR/opt/vps-stack/relay.py" /opt/vps-stack/relay.py
install -m 755 "$SCRIPT_DIR/opt/vps-stack/sync-rules.py" /opt/vps-stack/sync-rules.py
install -m 755 "$SCRIPT_DIR/opt/vps-stack/renew-cert.sh" /opt/vps-stack/renew-cert.sh
install -m 644 "$SCRIPT_DIR/opt/vps-stack/rules-attribution.txt" /opt/vps-stack/rules-attribution.txt
install -m 644 "$SCRIPT_DIR/opt/vps-stack/web/index.html" /opt/vps-stack/web/index.html
install -m 644 "$SCRIPT_DIR/opt/vps-stack/web/app.js" /opt/vps-stack/web/app.js
install -m 644 "$SCRIPT_DIR/opt/vps-stack/web/style.css" /opt/vps-stack/web/style.css

info "准备 sing-box"
SB_ARCH=""
case "$(uname -m)" in
    x86_64|amd64) SB_ARCH=amd64 ;;
    aarch64|arm64) SB_ARCH=arm64 ;;
    *) fail "不支持的 CPU 架构：$(uname -m)" ;;
esac
if [[ -x /usr/local/bin/sing-box ]] && /usr/local/bin/sing-box version >/dev/null 2>&1; then
    info "已存在 sing-box：$(/usr/local/bin/sing-box version | head -1)"
else
    VENDOR="$SCRIPT_DIR/vendor/sing-box-linux-$SB_ARCH"
    if [[ -f "$VENDOR" ]]; then
        info "使用安装包内置的 sing-box"
        install -m 755 "$VENDOR" /usr/local/bin/sing-box
    else
        SB_TMP="$(mktemp -d)"
        trap 'rm -rf "$SB_TMP"' EXIT
        SB_URL="https://github.com/SagerNet/sing-box/releases/download/v${SING_BOX_VERSION}/sing-box-${SING_BOX_VERSION}-linux-${SB_ARCH}.tar.gz"
        info "下载 sing-box ${SING_BOX_VERSION} ..."
        curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 "$SB_URL" -o "$SB_TMP/sing-box.tar.gz" \
            || fail "下载 sing-box 失败，请手动下载放到 /usr/local/bin/sing-box 后重试"
        tar -xzf "$SB_TMP/sing-box.tar.gz" -C "$SB_TMP"
        install -m 755 "$SB_TMP/sing-box-${SING_BOX_VERSION}-linux-${SB_ARCH}/sing-box" /usr/local/bin/sing-box
    fi
fi

info "生成服务端密钥与配置"
if [[ ! -s /etc/vps-stack/relay.secret ]]; then
    openssl rand -base64 32 | tr -d '\n' > /etc/vps-stack/relay.secret
    chown root:vps-panel /etc/vps-stack/relay.secret
    chmod 640 /etc/vps-stack/relay.secret
fi

if [[ -s /etc/vps-stack/config.json ]]; then
    python3 - "$PUBLIC_IP" "$NIC" <<'PY'
import json, sys
ip, nic = sys.argv[1:3]
path = '/etc/vps-stack/config.json'
data = json.load(open(path))
data['public_ip'] = ip
data['interface'] = nic
json.dump(data, open(path, 'w'), indent=2)
PY
    chown root:vps-panel /etc/vps-stack/config.json
    chmod 640 /etc/vps-stack/config.json
else
    KEYPAIR="$(/usr/local/bin/sing-box generate reality-keypair)"
    REALITY_PRIVATE="$(printf '%s\n' "$KEYPAIR" | awk -F': ' '/PrivateKey:/{print $2}')"
    REALITY_PUBLIC="$(printf '%s\n' "$KEYPAIR" | awk -F': ' '/PublicKey:/{print $2}')"
    REALITY_SHORT_ID="$(openssl rand -hex 8)"
    python3 - "$PUBLIC_IP" "$NIC" "$REALITY_SERVER" "$REALITY_SHORT_ID" "$REALITY_PRIVATE" "$REALITY_PUBLIC" <<'PY'
import json, sys
ip, nic, sni, sid, priv, pub = sys.argv[1:7]
json.dump({
    'public_ip': ip,
    'interface': nic,
    'reality_server': sni,
    'reality_short_id': sid,
    'reality_private': priv,
    'reality_public': pub,
}, open('/etc/vps-stack/config.json', 'w'), indent=2)
PY
    chown root:vps-panel /etc/vps-stack/config.json
    chmod 640 /etc/vps-stack/config.json
fi

info "配置 HAProxy（443 端口复用）与 systemd 服务"
if [[ ! -s /etc/vps-stack/tls/haproxy.pem ]]; then
    TLS_TMP="$(mktemp -d)"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
        -subj "/CN=${PUBLIC_IP}" -keyout "$TLS_TMP/key.pem" -out "$TLS_TMP/fullchain.pem" >/dev/null 2>&1
    install -m 640 -g vps-panel "$TLS_TMP/key.pem" /etc/vps-stack/tls/key.pem
    install -m 644 "$TLS_TMP/fullchain.pem" /etc/vps-stack/tls/fullchain.pem
    cat "$TLS_TMP/fullchain.pem" "$TLS_TMP/key.pem" > /etc/vps-stack/tls/haproxy.pem
    chmod 600 /etc/vps-stack/tls/haproxy.pem
    rm -rf "$TLS_TMP"
fi

sed "s/__PUBLIC_IP__/${PUBLIC_IP}/g" "$SCRIPT_DIR/etc/haproxy.cfg" > /etc/haproxy/haproxy.cfg
haproxy -c -f /etc/haproxy/haproxy.cfg

for unit in vps-panel.service vps-proxy.service vps-proxy-config.path vps-proxy-config.service \
            vps-relay.service vps-rules.service vps-rules.timer vps-acme.service vps-acme.timer; do
    sed "s/__PUBLIC_IP__/${PUBLIC_IP}/g" "$SCRIPT_DIR/systemd/$unit" > "/etc/systemd/system/$unit"
    chmod 644 "/etc/systemd/system/$unit"
done
install -d -m 755 /etc/polkit-1/rules.d
install -m 644 "$SCRIPT_DIR/etc/polkit/50-vps-rules-sync.rules" /etc/polkit-1/rules.d/50-vps-rules-sync.rules
systemctl daemon-reload

info "初始化面板数据库与初始管理员"
su -s /bin/sh vps-panel -c "/usr/bin/python3 /opt/vps-stack/panel.py init"
su -s /bin/sh vps-panel -c "/usr/local/bin/sing-box check -c /var/lib/vps-panel/sing-box.json" \
    || fail "生成的 sing-box 配置校验失败，请检查 /etc/vps-stack/config.json"

info "准备 acme.sh"
if [[ ! -x /var/lib/vps-acme-sh/acme.sh ]]; then
    if ! curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 \
        "https://raw.githubusercontent.com/acmesh-official/acme.sh/${ACME_VERSION}/acme.sh" \
        -o /var/lib/vps-acme-sh/acme.sh; then
        curl -fsSL --retry 3 --retry-delay 2 --connect-timeout 20 \
            "https://cdn.jsdelivr.net/gh/acmesh-official/acme.sh@${ACME_VERSION}/acme.sh" \
            -o /var/lib/vps-acme-sh/acme.sh || fail "下载 acme.sh 失败"
    fi
    chmod 700 /var/lib/vps-acme-sh/acme.sh
fi

if ss -ltn '( sport = :443 )' 2>/dev/null | grep -q LISTEN && ! systemctl is-active --quiet haproxy; then
    fail "443 端口已被其他程序占用，请先释放（本面板需要复用 443）"
fi

info "启动 HAProxy 并申请 Let's Encrypt IP 证书"
systemctl enable haproxy.service >/dev/null 2>&1 || true
systemctl restart haproxy.service
if ! /opt/vps-stack/renew-cert.sh; then
    warn "证书申请失败（需公网 443 可达且 IP 能被 Let's Encrypt 访问）。当前暂时使用自签证书，稍后可执行：systemctl start vps-acme.service"
fi

info "启动核心服务"
systemctl enable vps-relay.service vps-panel.service vps-proxy.service vps-proxy-config.path \
    vps-rules.timer vps-acme.timer >/dev/null 2>&1 || true
systemctl enable --now vnstat.service >/dev/null 2>&1 || true
systemctl restart vps-relay.service
systemctl restart vps-panel.service
systemctl restart vps-proxy.service
systemctl start vps-proxy-config.path
systemctl start vps-rules.timer vps-acme.timer
if ! systemctl start vps-rules.service; then
    warn "首次规则同步失败（可能是网络问题），稍后可在面板右下角点「手动更新」重试"
fi

echo
echo "========================================"
echo " 安装完成"
echo " 面板地址：https://${PUBLIC_IP}/"
echo " 初始账号密码保存在 /var/lib/vps-panel/bootstrap-access.txt："
echo "----------------------------------------"
sed 's/^/   /' /var/lib/vps-panel/bootstrap-access.txt 2>/dev/null || true
echo "========================================"
echo " 服务状态："
for svc in haproxy vps-panel vps-proxy vps-relay; do
    printf '   %-14s %s\n' "$svc" "$(systemctl is-active "$svc" 2>/dev/null || true)"
done
echo " 如遇证书失败可稍后重试：systemctl start vps-acme.service"
echo "========================================"
