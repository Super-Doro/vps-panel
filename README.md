# VPS 面板 + 代理一体化部署

自建 VPS 管理面板：订阅管理、流量统计、VLESS(REALITY) + Hysteria2 双协议接入、按订阅鉴权限速与流量配额、分流规则自动同步、网络测速。

> 仓库不包含任何真实服务器地址、密钥、管理员密码或订阅数据；这些内容会在安装时自动生成。

## 包含内容

| 组件 | 说明 |
|---|---|
| `panel.py` + `web/` | 自研 Python 管理面板（订阅、流量、规则、测速），仅监听 `127.0.0.1:8080`，由 HAProxy 对外提供 HTTPS |
| `relay.py` | 本地 SOCKS5 转发网关，按订阅鉴权、共享限速、流量配额与计费 |
| `sing-box` | VLESS + REALITY + Vision（TCP 443，经 HAProxy 分流）与 Hysteria2（UDP 443） |
| `sync-rules.py` | 每日同步 Loyalsoldier/clash-rules 分流规则（带重试与 jsDelivr 回退） |
| `renew-cert.sh` + `acme.sh` | 为公网 IP 自动申请/续签 Let's Encrypt 短期证书 |
| `haproxy` | 443 端口复用：ACME 验证 / REALITY / 面板 HTTPS 三路分流 |

## 环境要求

- Ubuntu 24.04（推荐）或 Debian 12，root 权限，systemd
- 一个**公网 IP**，且 443 端口（TCP + UDP）未被占用
- 服务器需能访问 GitHub（安装时下载 sing-box / 分流规则 / acme.sh）

## 安装

登录服务器，克隆仓库后执行安装脚本：

```bash
git clone https://github.com/Super-Doro/vps-panel.git
cd vps-panel
sudo bash install.sh <你的服务器公网IP>
# 例如：sudo bash install.sh 203.0.113.10
# 如果自动识别网卡失败，可手动指定：sudo bash install.sh 203.0.113.10 eth0
```

也可以直接下载仓库源码压缩包，解压后执行同样的命令。

脚本会自动完成：

1. 安装依赖（haproxy、vnstat、python3-qrcode 等）
2. 创建服务账号与目录，部署程序文件
3. 生成随机密钥：REALITY 密钥对、relay 密钥、管理员账号密码
4. 写入 `/etc/vps-stack/config.json`（公网 IP、网卡、伪装域名等）
5. 配置 HAProxy 与 systemd 服务并启动
6. 申请 Let's Encrypt IP 证书（ALPN 验证）
7. 首次同步分流规则

安装完成后会打印面板地址与初始账号密码，也可查看：

```bash
cat /var/lib/vps-panel/bootstrap-access.txt
```

面板地址：`https://<你的公网IP>/`

## 可选参数

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `SING_BOX_VERSION` | `1.14.11` | 在线下载 sing-box 的版本 |
| `ACME_VERSION` | `3.1.8` | acme.sh 版本 |
| `REALITY_SERVER` | `www.microsoft.com` | REALITY 伪装域名（SNI） |

## 端口与链路

| 端口 | 用途 |
|---|---|
| `443/TCP` | HAProxy 复用：ACME 验证、REALITY(VLESS)、面板 HTTPS |
| `443/UDP` | Hysteria2 |
| `127.0.0.1:8080` | 面板后端（仅本机） |
| `127.0.0.1:9443` | sing-box VLESS 入站（仅本机） |
| `127.0.0.1:1080` | relay SOCKS5 网关（仅本机） |

## 常见问题

**证书申请失败**
需要 Let's Encrypt 能从公网访问你的 `IP:443`。若服务器在 NAT 后、CDN 后或 443 被占用会失败。可稍后重试：
```bash
systemctl start vps-acme.service
```
失败时面板会暂时使用自签证书，浏览器需手动信任；Hysteria2 客户端也会校验证书。

**首次规则同步失败**
多为 GitHub 访问受限，可稍后在面板右下角「公共规则」点「手动更新」重试，或手动执行：
```bash
systemctl start vps-rules.service
```

**忘记管理员密码**
执行仓库中的重置脚本（会生成新账号密码并作废旧登录会话）：
```bash
sudo bash reset-admin.sh
```

**卸载**
```bash
sudo bash uninstall.sh        # 会二次确认
sudo bash uninstall.sh --yes  # 跳过确认
```

**修改伪装域名 / 网卡**
编辑 `/etc/vps-stack/config.json` 后重启 `vps-panel` 与 `vps-proxy`，并同步修改 `/etc/haproxy/haproxy.cfg` 中的 `www.microsoft.com` 分流条件。

## 文件位置

| 路径 | 内容 |
|---|---|
| `/opt/vps-stack/` | 面板与代理脚本、前端静态文件 |
| `/etc/vps-stack/config.json` | 公网 IP、网卡、REALITY 密钥等 |
| `/etc/vps-stack/relay.secret` | relay 鉴权密钥 |
| `/etc/vps-stack/tls/` | 证书与私钥 |
| `/var/lib/vps-panel/` | 数据库、订阅数据、初始账号密码 |
| `/var/lib/vps-rules/` | 分流规则版本目录 |
| `/etc/systemd/system/vps-*.service` | systemd 服务单元 |
| `/etc/haproxy/haproxy.cfg` | HAProxy 配置 |

## 安全提示

- 初始账号密码在 `/var/lib/vps-panel/bootstrap-access.txt`（仅 `vps-panel` 用户与 root 可读），请妥善保管。
- 建议安装后尽快在云厂商安全组中只放行必要端口（22/443），并考虑使用 SSH 密钥登录、关闭 root 密码登录。

## 开源许可

本项目采用 [MIT License](LICENSE) 开源。
