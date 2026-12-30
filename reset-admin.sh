#!/usr/bin/env bash
# 重置面板管理员账号密码（保留订阅与流量数据）
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "请使用 root 运行" >&2; exit 1; }
[[ -f /var/lib/vps-panel/panel.sqlite3 ]] || { echo "未找到面板数据库，请先安装" >&2; exit 1; }

su -s /bin/sh vps-panel -c "/usr/bin/python3 - <<'PY'
import importlib.util, secrets, sqlite3
spec = importlib.util.spec_from_file_location('panel', '/opt/vps-stack/panel.py')
panel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(panel)

username = 'admin-' + secrets.token_hex(3)
password = secrets.token_urlsafe(24)
salt = secrets.token_bytes(16)

conn = sqlite3.connect('/var/lib/vps-panel/panel.sqlite3')
with conn:
    conn.execute('DELETE FROM admin')
    conn.execute('DELETE FROM sessions')
    conn.execute('INSERT INTO admin VALUES(?,?,?)', (username, salt, panel.password_digest(password, salt)))
conn.close()

url = panel.read_config()['public_ip']
panel.atomic_write(panel.STATE / 'bootstrap-access.txt',
                   f'面板 https://{url}/\n账号 {username}\n密码 {password}\n')
print(f'已重置管理员：{username}')
print(f'新密码：{password}')
PY"
echo "已写入 /var/lib/vps-panel/bootstrap-access.txt"
