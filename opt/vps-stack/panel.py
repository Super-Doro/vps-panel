#!/usr/bin/env python3
import argparse
import base64
import calendar
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import shutil
import sqlite3
import ssl
import subprocess
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import date, datetime, time as clock_time, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import BytesIO
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit
from zoneinfo import ZoneInfo

GB = 1000 ** 3
GIB = 1024 ** 3
ZONE = ZoneInfo('Asia/Shanghai')
ROOT = Path(__file__).resolve().parent
CONFIG = Path('/etc/vps-stack')
STATE = Path('/var/lib/vps-panel')
RULES = Path('/var/lib/vps-rules/current')
DB = STATE / 'panel.sqlite3'
PROXY = STATE / 'sing-box.json'
SING_BOX = '/usr/local/bin/sing-box'
USER_PATH = re.compile(r'/api/users/(sub-[0-9a-f]{24})(/rotate)?\Z')
SUB_PATH = re.compile(r'/sub/([A-Za-z0-9_-]{43})/(flclash\.yaml|clash-verge\.yaml|mihomo\.yaml|sing-box\.json|links\.txt)\Z')
VLESS_NAME = '主线路（VLESS）'
HY2_NAME = '备用线路（Hysteria2）'
PROVIDERS = {
    **dict.fromkeys('reject private apple icloud google direct proxy gfw tld-not-cn'.split(), 'domain'),
    **dict.fromkeys('telegramcidr lancidr cncidr'.split(), 'ipcidr'),
    'applications': 'classical',
}
COOKIE = '__Host-vps-session'
SESSION_SECONDS = 12 * 60 * 60
RULE_ORDERS = {
    'whitelist': ('applications,DIRECT', 'private,DIRECT', 'reject,REJECT', 'icloud,DIRECT',
                  'apple,DIRECT', 'google,PROXY', 'proxy,PROXY', 'direct,DIRECT',
                  'lancidr,DIRECT', 'telegramcidr,PROXY', 'cncidr,DIRECT'),
    'blacklist': ('applications,DIRECT', 'private,DIRECT', 'reject,REJECT', 'lancidr,DIRECT',
                  'telegramcidr,PROXY', 'tld-not-cn,PROXY', 'gfw,PROXY'),
}


class BadRequest(ValueError):
    pass


@contextmanager
def database():
    conn = sqlite3.connect(DB, timeout=5)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def password_digest(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=32768, r=8, p=1, maxmem=64 * 1024 ** 2)


def secrets_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def read_config():
    config = json.loads((CONFIG / 'config.json').read_text())
    config['relay_secret'] = (CONFIG / 'relay.secret').read_text().strip()
    return config


def atomic_write(path, text):
    descriptor, name = tempfile.mkstemp(dir=path.parent, prefix=f'.{path.name}.')
    try:
        with os.fdopen(descriptor, 'w', encoding='utf-8') as output:
            output.write(text)
            output.flush()
            os.fsync(output.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def proxy_config(conn, config):
    users = conn.execute('SELECT id, uuid, hy_password FROM users ORDER BY id').fetchall()
    tls = CONFIG / 'tls'
    return {
        'log': {'level': 'warn', 'timestamp': True},
        'dns': {'servers': [{'type': 'local', 'tag': 'system'}]},
        'inbounds': [
            {'type': 'vless', 'tag': 'vless-in', 'listen': '127.0.0.1', 'listen_port': 9443,
             'users': [{'name': u['id'], 'uuid': u['uuid'], 'flow': 'xtls-rprx-vision'} for u in users],
             'tls': {'enabled': True, 'server_name': config['reality_server'], 'reality': {
                 'enabled': True, 'private_key': config['reality_private'], 'short_id': [config['reality_short_id']],
                 'handshake': {'server': config['reality_server'], 'server_port': 443}}}},
            {'type': 'hysteria2', 'tag': 'hy2-in', 'listen': config['public_ip'], 'listen_port': 443,
             'ignore_client_bandwidth': True,
             'users': [{'name': u['id'], 'password': u['hy_password']} for u in users],
             'tls': {'enabled': True, 'certificate_path': str(tls / 'fullchain.pem'),
                     'key_path': str(tls / 'key.pem')}},
        ],
        'outbounds': [{'type': 'direct', 'tag': 'internal-default'}] + [
            {'type': 'socks', 'tag': u['id'], 'server': '127.0.0.1', 'server_port': 1080,
             'version': '5', 'username': u['id'], 'password': config['relay_secret']} for u in users
        ],
        'route': {'rules': [
            {'auth_user': [u['id']], 'action': 'route', 'outbound': u['id']} for u in users
        ] + [{'inbound': ['vless-in', 'hy2-in'], 'action': 'reject'}]},
    }


def apply_proxy_config(conn, config):
    text = json.dumps(proxy_config(conn, config), indent=2)
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=STATE) as staged:
        staged.write(text)
        staged.flush()
        subprocess.run([SING_BOX, 'check', '-c', staged.name], timeout=8, check=True, capture_output=True)
    atomic_write(PROXY, text)


def create_account(conn, values):
    user_id = 'sub-' + secrets.token_hex(12)
    conn.execute('''INSERT INTO users
        (id,name,uuid,hy_password,token,enabled,speed_mbps,quota_bytes,expires_at,rule_mode)
        VALUES(?,?,?,?,?,?,?,?,?,?)''', (user_id, values['name'], str(uuid.uuid4()),
        secrets.token_urlsafe(24), secrets.token_urlsafe(32), values['enabled'], values['speed_mbps'],
        values['quota_bytes'], values['expires_at'], values['rule_mode']))
    return user_id


def initialize(config):
    username = 'admin-' + secrets.token_hex(3)
    password = secrets.token_urlsafe(24)
    with database() as conn:
        conn.execute('PRAGMA journal_mode=WAL')
        conn.executescript('''
            CREATE TABLE IF NOT EXISTS admin(username TEXT PRIMARY KEY,salt BLOB NOT NULL,digest BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,csrf TEXT NOT NULL,expires_at INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS users(
                id TEXT PRIMARY KEY, name TEXT NOT NULL, uuid TEXT NOT NULL UNIQUE,
                hy_password TEXT NOT NULL UNIQUE, token TEXT NOT NULL UNIQUE,
                enabled INTEGER NOT NULL, speed_mbps REAL, quota_bytes INTEGER, expires_at INTEGER,
                upload INTEGER NOT NULL DEFAULT 0, download INTEGER NOT NULL DEFAULT 0,
                rule_mode TEXT NOT NULL DEFAULT 'whitelist');
        ''')
        if not conn.execute('SELECT 1 FROM admin').fetchone():
            salt = secrets.token_bytes(16)
            conn.execute('INSERT INTO admin VALUES(?,?,?)', (username, salt, password_digest(password, salt)))
            atomic_write(STATE / 'bootstrap-access.txt', f"面板 https://{config['public_ip']}/\n账号 {username}\n密码 {password}\n")
        if not conn.execute('SELECT 1 FROM users').fetchone():
            user_id = create_account(conn, dict(name='默认订阅', enabled=1, speed_mbps=None, quota_bytes=None,
                                                expires_at=None, rule_mode='whitelist'))
            conn.execute('INSERT OR REPLACE INTO settings VALUES(?,?)', ('package_subscription_id', json.dumps(user_id)))
        atomic_write(PROXY, json.dumps(proxy_config(conn, config), indent=2))


def optional_number(value, label, maximum):
    if type(value) is bool:
        raise BadRequest(f'{label}格式不正确。')
    if value in (None, '', 0, '0'):
        return None
    try:
        number = float(value)
    except (ValueError, TypeError):
        raise BadRequest(f'{label}格式不正确。') from None
    if not 0 < number <= maximum:
        raise BadRequest(f'{label}超出范围。')
    return number


def optional_date(value):
    if value in (None, ''):
        return None
    if not isinstance(value, str) or not re.fullmatch(r'\d{4}-\d\d-\d\d', value):
        raise BadRequest('日期格式应为 YYYY-MM-DD。')
    try:
        result = date.fromisoformat(value)
        if not 2000 <= result.year <= 2199:
            raise ValueError
        return result
    except ValueError:
        raise BadRequest('日期超出范围。') from None


def subscription_values(body):
    name = body.get('name')
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 64 or any(ord(c) < 32 for c in name):
        raise BadRequest('订阅名称应为 1–64 个字符。')
    expiry = optional_date(body.get('expires_on'))
    quota = optional_number(body.get('quota_gib'), '流量', 100_000)
    speed = optional_number(body.get('speed_mbps'), '速率', 10_000)
    mode = body.get('rule_mode', 'whitelist')
    enabled = body.get('enabled', True)
    if mode not in ('whitelist', 'blacklist') or type(enabled) is not bool:
        raise BadRequest('订阅状态或分流模式无效。')
    return {'name': name.strip(), 'speed_mbps': speed, 'quota_bytes': max(1, int(quota * GIB)) if quota else None,
            'expires_at': int(datetime.combine(expiry + timedelta(days=1), clock_time(), ZONE).timestamp()) if expiry else None,
            'enabled': int(enabled), 'rule_mode': mode}


def settings_values(body):
    monthly_field, unit = ('monthly_gb', GB) if 'monthly_gb' in body else ('monthly_gib', GIB)
    monthly = optional_number(body.get(monthly_field), '套餐流量', 1_000_000)
    expiry = optional_date(body.get('expires_on'))
    day = body.get('billing_day', 1)
    if type(day) is not int or not 1 <= day <= 31:
        raise BadRequest('流量重置日应为 1–31。')
    return dict(monthly_bytes=max(1, int(monthly * unit)) if monthly else None,
                billing_day=day, expires_on=expiry.isoformat() if expiry else '')


def read_settings(conn):
    settings = dict(monthly_bytes=None, billing_day=1, expires_on='')
    settings.update({row['key']: json.loads(row['value']) for row in conn.execute('SELECT * FROM settings')})
    return settings


def subscription_links(base, token):
    url = f'{base}/sub/{token}'
    return dict(flclash=f'{url}/flclash.yaml', clashverge=f'{url}/clash-verge.yaml', mihomo=f'{url}/mihomo.yaml',
                singbox=f'{url}/sing-box.json', links=f'{url}/links.txt')


def shadowrocket_import_url(url, name):
    remark = f"remark={quote(name, safe='')}"
    named_url = f'{url}?{remark}'
    encoded = base64.b64encode(named_url.encode()).decode('ascii')
    return f'shadowrocket://add/sub://{encoded}?{remark}'


def binary_display_bytes(value, magnitude):
    # These clients label binary display units MB/GB. Match the panel's decimal amounts.
    unit = next((power for power in (4, 3, 2, 1) if magnitude >= 1000 ** power), 0)
    decimal = 1000 ** unit
    return (value * 1024 ** unit + decimal // 2) // decimal


def mihomo_profile(user, config):
    import yaml

    ip = config['public_ip']
    profile = {'mixed-port': 7890, 'mode': 'rule', 'log-level': 'warning', 'allow-lan': False,
               'proxies': [
                   {'name': VLESS_NAME, 'type': 'vless', 'server': ip, 'port': 443, 'uuid': user['uuid'],
                    'flow': 'xtls-rprx-vision', 'udp': True, 'tls': True, 'servername': config['reality_server'],
                    'client-fingerprint': 'chrome', 'reality-opts': {'public-key': config['reality_public'],
                    'short-id': config['reality_short_id']}},
                   {'name': HY2_NAME, 'type': 'hysteria2', 'server': ip, 'port': 443, 'password': user['hy_password'],
                    'sni': ip, 'skip-cert-verify': False},
               ], 'proxy-groups': [{'name': 'PROXY', 'type': 'select', 'proxies': [VLESS_NAME, HY2_NAME]}],
               'rule-providers': {name: {'type': 'http', 'behavior': behavior, 'url': f'https://{ip}/rules/{name}.txt',
                                         'path': f'./ruleset/vps-{name}.yaml', 'interval': 86400}
                                  for name, behavior in PROVIDERS.items()},
               'rules': [f'IP-CIDR,{ip}/32,DIRECT,no-resolve'] +
                        [f'RULE-SET,{rule}' for rule in RULE_ORDERS[user['rule_mode']]] +
                        ['MATCH,PROXY' if user['rule_mode'] == 'whitelist' else 'MATCH,DIRECT']}
    return yaml.safe_dump(profile, allow_unicode=True, sort_keys=False)


def singbox_profile(user, config):
    host = config['public_ip']
    return json.dumps({
        'log': {'level': 'warn'},
        'inbounds': [{'type': 'mixed', 'tag': 'local', 'listen': '127.0.0.1', 'listen_port': 7890}],
        'outbounds': [
            {'type': 'selector', 'tag': 'proxy', 'outbounds': [VLESS_NAME, HY2_NAME]},
            {'type': 'vless', 'tag': VLESS_NAME, 'server': host, 'server_port': 443,
             'uuid': user['uuid'], 'flow': 'xtls-rprx-vision', 'packet_encoding': 'xudp', 'tls': {
                 'enabled': True, 'server_name': config['reality_server'], 'utls': {'enabled': True, 'fingerprint': 'chrome'},
                 'reality': {'enabled': True, 'public_key': config['reality_public'], 'short_id': config['reality_short_id']}}},
            {'type': 'hysteria2', 'tag': HY2_NAME, 'server': host, 'server_port': 443,
              'password': user['hy_password'], 'tls': {'enabled': True, 'server_name': host}},
            {'type': 'direct', 'tag': 'direct'},
        ], 'route': {
            'rules': [{'ip_cidr': [f'{host}/32'], 'action': 'route', 'outbound': 'direct'}],
            'final': 'proxy',
        },
    }, ensure_ascii=False, indent=2)


def share_links(user, config):
    host = config['public_ip']
    query = urlencode({'encryption': 'none', 'security': 'reality', 'type': 'tcp', 'flow': 'xtls-rprx-vision',
                       'sni': config['reality_server'], 'fp': 'chrome', 'pbk': config['reality_public'],
                       'sid': config['reality_short_id']})
    links = f"vless://{user['uuid']}@{host}:443?{query}#{quote(VLESS_NAME, safe='')}\n"
    links += f"hysteria2://{user['hy_password']}@{host}:443?{urlencode({'sni': host})}#{quote(HY2_NAME, safe='')}\n"
    return base64.b64encode(links.encode()).decode() + '\n'


def period_start(day):
    today = datetime.now(ZONE).date()
    this_month = today.replace(day=min(day, calendar.monthrange(today.year, today.month)[1]))
    if today >= this_month:
        return this_month
    prior = today.replace(day=1) - timedelta(days=1)
    return prior.replace(day=min(day, prior.day))


class Metrics:
    def __init__(self, nic):
        self.nic = nic
        self.previous = None
        self.current = {}
        threading.Thread(target=self.sample, daemon=True).start()

    def sample(self):
        while True:
            try:
                cpu = [int(field) for field in Path('/proc/stat').read_text().splitlines()[0].split()[1:9]]
                memory = {key[:-1]: int(value) * 1024 for key, value, *_ in
                          (line.split() for line in Path('/proc/meminfo').read_text().splitlines())}
                stats = Path('/sys/class/net') / self.nic / 'statistics'
                rx = int((stats / 'rx_bytes').read_text())
                tx = int((stats / 'tx_bytes').read_text())
                disk = shutil.disk_usage('/')
                now = time.monotonic()
                idle = cpu[3] + cpu[4]
                total = sum(cpu)
                values = dict(cpu_percent=0, rx_bps=0, tx_bps=0)
                if self.previous:
                    then, last_total, last_idle, last_rx, last_tx = self.previous
                    if total > last_total:
                        values['cpu_percent'] = round(100 * (1 - (idle - last_idle) / (total - last_total)), 1)
                    values.update(rx_bps=max(0, round(8 * (rx - last_rx) / (now - then))),
                                  tx_bps=max(0, round(8 * (tx - last_tx) / (now - then))))
                self.previous = (now, total, idle, rx, tx)
                self.current = dict(values, memory_total=memory['MemTotal'], memory_used=memory['MemTotal'] - memory['MemAvailable'],
                                    swap_total=memory['SwapTotal'], swap_used=memory['SwapTotal'] - memory['SwapFree'],
                                    disk_total=disk.total, disk_used=disk.used, rx_bytes=rx, tx_bytes=tx)
            except (OSError, ValueError, KeyError):
                pass
            time.sleep(1)

    def read(self, settings):
        start = period_start(settings['billing_day'])
        observed = dict(self.current)
        observed.update(month_period_start=start.isoformat(), month_rx=None, month_tx=None, remaining_bytes=None)
        try:
            result = subprocess.check_output(['/usr/bin/vnstat', '-i', self.nic, '--json', 'd', '62'], timeout=3,
                                             env={**os.environ, 'TZ': 'Asia/Shanghai'})
            traffic = json.loads(result)['interfaces'][0]['traffic']
            observed.update(rx_bytes=traffic['total']['rx'], tx_bytes=traffic['total']['tx'])
            rows = [d for d in traffic['day'] if date(**d['date']) >= start]
            observed.update(month_rx=sum(d['rx'] for d in rows), month_tx=sum(d['tx'] for d in rows))
            if settings['monthly_bytes'] is not None:
                # 商家流量包按单向（出站 TX）计费，入站不计入额度
                observed['remaining_bytes'] = max(0, settings['monthly_bytes'] - observed['month_tx'])
        except (subprocess.SubprocessError, KeyError, ValueError, IndexError):
            pass
        return observed


class PanelServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, config):
        super().__init__(('127.0.0.1', 8080), Handler)
        self.config = config
        self.base = f"https://{config['public_ip']}"
        self.metrics = Metrics(config['interface'])
        self.config_lock = threading.Lock()
        self.login_lock = threading.Lock()
        self.login_attempts = {}
        self.login_workers = threading.BoundedSemaphore(2)
        self.rules_sync_lock = threading.Lock()
        self.rules_sync = {'running': False, 'error': None}
        self.speedtest_lock = threading.Lock()
        self.speedtest = {'running': False, 'phase': None, 'latency_ms': None,
                          'down_mbps': None, 'up_mbps': None, 'error': None, 'finished_at': None}

    def trigger_rules_sync(self):
        with self.rules_sync_lock:
            if self.rules_sync['running']:
                return False
            self.rules_sync.update(running=True, error=None)

        def worker():
            try:
                result = subprocess.run(['/usr/bin/systemctl', 'start', 'vps-rules.service'],
                                        timeout=140, capture_output=True, text=True)
                error = None
                if result.returncode:
                    lines = (result.stderr or result.stdout or '').strip().splitlines()
                    error = (lines[-1] if lines else '规则同步失败。')[:200]
            except (OSError, subprocess.SubprocessError) as failure:
                error = str(failure)[:200]
            with self.rules_sync_lock:
                self.rules_sync.update(running=False, error=error)

        threading.Thread(target=worker, daemon=True).start()
        return True

    def trigger_speedtest(self):
        with self.speedtest_lock:
            if self.speedtest['running']:
                return False
            self.speedtest.update(running=True, phase='latency', latency_ms=None,
                                  down_mbps=None, up_mbps=None, error=None)
        threading.Thread(target=self._speedtest_worker, daemon=True).start()
        return True

    def _speedtest_worker(self):
        # Measures the server's own egress quality against Cloudflare's speed endpoint.
        host = 'speed.cloudflare.com'
        try:
            conn = http.client.HTTPSConnection(host, timeout=25, context=ssl.create_default_context())
            conn.request('GET', '/__down?bytes=0')
            conn.getresponse().read()
            samples = []
            for _ in range(8):
                start = time.monotonic()
                conn.request('GET', '/__down?bytes=0')
                conn.getresponse().read()
                samples.append((time.monotonic() - start) * 1000)
            samples.sort()
            latency = round(samples[len(samples) // 2], 1)
            with self.speedtest_lock:
                self.speedtest.update(phase='download', latency_ms=latency)

            size = 25_000_000
            start = time.monotonic()
            conn.request('GET', f'/__down?bytes={size}')
            response = conn.getresponse()
            received = 0
            while chunk := response.read(262144):
                received += len(chunk)
            elapsed = time.monotonic() - start
            down = round(received * 8 / 1e6 / elapsed, 2) if elapsed > 0 and received else 0
            with self.speedtest_lock:
                self.speedtest.update(phase='upload', down_mbps=down)

            upsize = 10_000_000
            start = time.monotonic()
            conn.request('POST', '/__up', body=b'\0' * upsize,
                         headers={'Content-Type': 'application/octet-stream'})
            conn.getresponse().read()
            elapsed = time.monotonic() - start
            up = round(upsize * 8 / 1e6 / elapsed, 2) if elapsed > 0 else 0
            conn.close()
            with self.speedtest_lock:
                self.speedtest.update(running=False, phase=None, up_mbps=up, finished_at=int(time.time()))
        except (OSError, http.client.HTTPException, ValueError) as failure:
            with self.speedtest_lock:
                self.speedtest.update(running=False, phase=None, error=str(failure)[:200])


class Handler(BaseHTTPRequestHandler):
    server_version = 'VPS'
    timeout = 12

    def log_message(self, *args):
        pass  # Subscription tokens are embedded in request paths.

    def response_headers(self, code, size, content, headers):
        self.send_response(code)
        self.send_header('Content-Type', content)
        self.send_header('Content-Length', str(size))
        self.send_header('Cache-Control', (headers or {}).get('Cache-Control', 'no-store'))
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        for key, value in (headers or {}).items():
            if key != 'Cache-Control':
                self.send_header(key, value)
        self.end_headers()

    def respond(self, code, body=b'', content='application/json; charset=utf-8', headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.response_headers(code, len(body), content, headers)
        if body and self.command != 'HEAD':
            self.wfile.write(body)

    def json(self, code, data, headers=None):
        self.respond(code, json.dumps(data, ensure_ascii=False), headers=headers)

    def session(self, conn):
        from http.cookies import CookieError, SimpleCookie

        try:
            cookie = SimpleCookie(self.headers.get('Cookie', '')).get(COOKIE)
        except CookieError:
            return None
        if cookie and re.fullmatch(r'[A-Za-z0-9_-]{43}', cookie.value):
            return conn.execute('SELECT * FROM sessions WHERE token_hash=? AND expires_at>?',
                                (secrets_digest(cookie.value), int(time.time()))).fetchone()
        return None

    def body(self):
        if self.headers.get_content_type() != 'application/json':
            raise BadRequest('请求须为 JSON。')
        try:
            length = int(self.headers.get('Content-Length', '0'))
            if not 0 < length <= 4096:
                raise ValueError
            result = json.loads(self.rfile.read(length))
            if not isinstance(result, dict):
                raise ValueError
            return result
        except (ValueError, UnicodeError):
            raise BadRequest('请求数据无效。') from None

    def login(self, conn, body):
        now = time.monotonic()
        ip = self.headers.get('X-Forwarded-For', 'local')
        with self.server.login_lock:
            attempts = self.server.login_attempts
            for key in [key for key, item in attempts.items() if now - item[0] >= 300]:
                del attempts[key]
            if len(attempts) >= 4096 and ip not in attempts:
                self.json(429, {'error': '登录请求过多，请稍后再试。'})
                return
            first, count = attempts.get(ip, (now, 0))
            limited = count >= 8
            if not limited:
                attempts[ip] = (first, count + 1)
        if limited or not self.server.login_workers.acquire(blocking=False):
            self.json(429, {'error': '登录请求过多，请稍后再试。'})
            return
        try:
            username, password = body.get('username'), body.get('password')
            row = conn.execute('SELECT * FROM admin LIMIT 1').fetchone()
            digest = password_digest(password, row['salt']) if isinstance(password, str) and 0 < len(password) <= 256 else b''
            valid = hmac.compare_digest(digest, row['digest']) and username == row['username']
        finally:
            self.server.login_workers.release()
        if not valid:
            self.json(401, {'error': '账号或密码错误。'})
            return
        with self.server.login_lock:
            self.server.login_attempts.pop(ip, None)
        token = secrets.token_urlsafe(32)
        conn.execute('DELETE FROM sessions WHERE expires_at<=?', (int(time.time()),))
        conn.execute('INSERT INTO sessions VALUES(?,?,?)',
                     (secrets_digest(token), secrets.token_urlsafe(32), int(time.time()) + SESSION_SECONDS))
        conn.commit()
        self.json(200, {'ok': True}, {'Set-Cookie': f'{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECONDS}'})

    def file(self, path, mime, cache=False):
        try:
            stream = path.open('rb')
        except FileNotFoundError:
            self.json(404, {'error': '文件尚未发布。'})
            return
        with stream:
            stat = os.fstat(stream.fileno())
            headers = {'Cache-Control': 'public, max-age=3600'} if cache else None
            self.response_headers(200, stat.st_size, mime, headers)
            if self.command != 'HEAD':
                shutil.copyfileobj(stream, self.wfile, length=65536)

    def rules(self, path):
        if path == '/rules/attribution.txt':
            self.file(ROOT / 'rules-attribution.txt', 'text/plain; charset=utf-8')
        elif path == '/rules/manifest.json':
            self.file(RULES / 'manifest.json', 'application/json; charset=utf-8')
        elif path.removeprefix('/rules/').removesuffix('.txt') in PROVIDERS and path.endswith('.txt'):
            self.file(RULES / path.removeprefix('/rules/'), 'text/yaml; charset=utf-8', cache=True)
        elif path == '/rules/':
            links = ''.join(f'<li><a href="{name}.txt">{name}.txt</a> <small>{behavior}</small></li>'
                            for name, behavior in PROVIDERS.items())
            self.respond(200, '<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" '
                         'content="width=device-width, initial-scale=1"><link rel="stylesheet" href="/assets/style.css">'
                         '<title>分流规则</title><main><h1>Clash / Mihomo 分流规则</h1>'
                         '<p>建议客户端更新间隔为 86400 秒。规则内容和数据来源见下方链接。</p>'
                         f'<ul>{links}</ul><p><a href="manifest.json">同步记录</a> · '
                         '<a href="attribution.txt">来源和许可</a></p></main></html>', 'text/html; charset=utf-8')
        else:
            self.json(404, {'error': '没有这个规则。'})

    def subscription_headers(self, conn, user, binary_display=False):
        title = base64.b64encode(user['name'].encode()).decode('ascii')
        upload, download = user['upload'], user['download']
        quota, expires = user['quota_bytes'], user['expires_at']
        # An explicit subscription expiry is stored as midnight after the selected date.
        expires = expires - 1 if expires else 0
        settings = read_settings(conn)
        if user['id'] == settings.get('package_subscription_id'):
            # Report the relay's actual per-subscription counters so clients show
            # the same usage as the panel; vnstat NIC totals are a different metric.
            if quota is None and settings['monthly_bytes'] is not None:
                quota = settings['monthly_bytes']
            if not expires and settings['expires_on']:
                expires_on = date.fromisoformat(settings['expires_on'])
                expires = int(datetime.combine(expires_on, clock_time(23, 59, 59), ZONE).timestamp())
        quota = quota or 0
        filename = quote(user['name'], safe='')
        headers = {
            'Profile-Title': f'base64:{title}', 'Profile-Update-Interval': '24',
            'Content-Disposition': f"attachment; filename=\"VPS\"; filename*=UTF-8''{filename}",
        }
        if binary_display:
            used = upload + download
            upload = binary_display_bytes(upload, used)
            download = binary_display_bytes(download, used)
            quota = binary_display_bytes(quota, quota)
        headers['Subscription-Userinfo'] = f'upload={upload}; download={download}; total={quota}; expire={expires}'
        return headers

    def download(self, conn, match):
        token, output = match.groups()
        user = conn.execute('SELECT * FROM users WHERE token=?', (token,)).fetchone()
        if not user or not user['enabled'] or (user['expires_at'] and user['expires_at'] <= time.time()):
            self.json(404, {'error': '该订阅不可用。'})
            return
        varies = output in ('links.txt', 'mihomo.yaml')
        agent = self.headers.get('User-Agent', '').casefold()
        binary_client = agent.strip() == 'clash.meta/mihomo' or any(
            marker in agent for marker in ('flclash', 'clash-verge', 'gui.for.clash'))
        binary_display = output in ('flclash.yaml', 'clash-verge.yaml') or (varies and binary_client)
        mihomo_client = any(marker in agent for marker in ('mihomo', 'clash.meta', 'gui.for.clash'))
        if binary_display or (output == 'links.txt' and mihomo_client):
            output = 'mihomo.yaml'
        headers = self.subscription_headers(conn, user, binary_display=binary_display)
        if varies:
            headers['Vary'] = 'User-Agent'
        render, mime = {'mihomo.yaml': (mihomo_profile, 'text/yaml'), 'sing-box.json': (singbox_profile, 'application/json'),
                        'links.txt': (share_links, 'text/plain')}[output]
        self.respond(200, render(user, self.server.config), mime + '; charset=utf-8', headers)

    def subscription_qr(self, conn, match):
        import qrcode

        if not conn.execute('SELECT 1 FROM users WHERE token=?', (match[1],)).fetchone():
            self.json(404, {'error': '订阅不存在。'})
            return
        url = self.server.base + match[0]
        with BytesIO() as png:
            qrcode.make(url, box_size=7, border=4).save(png, format='PNG')
            self.respond(200, png.getvalue(), 'image/png')

    def speedtest_status(self):
        with self.server.speedtest_lock:
            self.json(200, dict(self.server.speedtest))

    def speedtest_ping(self):
        self.json(200, {'ok': True})

    def speedtest_down(self):
        from urllib.parse import parse_qs
        try:
            size = int(parse_qs(urlsplit(self.path).query).get('bytes', ['0'])[0])
        except ValueError:
            size = 0
        size = max(0, min(size, 30_000_000))
        self.response_headers(200, size, 'application/octet-stream', None)
        if self.command == 'HEAD' or size == 0:
            return
        chunk = b'\0' * 262144
        sent = 0
        while sent < size:
            block = min(len(chunk), size - sent)
            self.wfile.write(chunk if block == len(chunk) else chunk[:block])
            sent += block

    def speedtest_up(self):
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            length = 0
        length = max(0, min(length, 20_000_000))
        received = 0
        while received < length:
            data = self.rfile.read(min(262144, length - received))
            if not data:
                break
            received += len(data)
        self.json(200, {'received': received})

    def list_state(self, conn, session):
        users = []
        for row in conn.execute('''SELECT id,name,enabled,speed_mbps,quota_bytes,expires_at,upload,download,
                                   rule_mode,token FROM users ORDER BY rowid'''):
            user = dict(row)
            user['urls'] = subscription_links(self.server.base, user.pop('token'))
            user['shadowrocket_url'] = shadowrocket_import_url(user['urls']['links'], user['name'])
            users.append(user)
        rules = {'url': self.server.base + '/rules/', 'commit': None, 'updated_at': None}
        try:
            manifest = json.loads((RULES / 'manifest.json').read_text())
            rules.update(commit=manifest['upstream_commit'], updated_at=manifest['synced_at'])
        except (OSError, ValueError, KeyError):
            pass
        with self.server.rules_sync_lock:
            rules.update(syncing=self.server.rules_sync['running'], sync_error=self.server.rules_sync['error'])
        self.json(200, dict(csrf=session['csrf'], users=users, settings=read_settings(conn), rules=rules))

    def mutate(self, conn, path, session):
        if not hmac.compare_digest(self.headers.get('X-CSRF-Token', ''), session['csrf']):
            self.json(403, {'error': '会话校验失败，请刷新后重试。'})
            return
        body = {} if self.command == 'DELETE' else self.body()
        if self.command == 'POST' and path == '/api/rules/refresh':
            if not self.server.trigger_rules_sync():
                self.json(409, {'error': '规则正在更新中，请稍候。'})
                return
            self.json(202, {'ok': True})
        elif self.command == 'POST' and path == '/api/speedtest':
            if not self.server.trigger_speedtest():
                self.json(409, {'error': '测速正在进行中，请稍候。'})
                return
            self.json(202, {'ok': True})
        elif self.command == 'POST' and path == '/api/logout':
            conn.execute('DELETE FROM sessions WHERE token_hash=?', (session['token_hash'],))
            conn.commit()
            self.json(200, {'ok': True}, {'Set-Cookie': f'{COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0'})
        elif self.command == 'POST' and path == '/api/settings':
            values = settings_values(body)
            conn.executemany('INSERT OR REPLACE INTO settings VALUES(?,?)', [(k, json.dumps(v)) for k, v in values.items()])
            conn.commit()
            self.json(200, values)
        elif self.command == 'POST' and path == '/api/users':
            values = subscription_values(body)
            with self.server.config_lock:
                if conn.execute('SELECT count(*) FROM users').fetchone()[0] >= 128:
                    raise BadRequest('已达到 128 条订阅。')
                user_id = create_account(conn, values)
                apply_proxy_config(conn, self.server.config)
                conn.commit()
            self.json(201, {'id': user_id})
        elif (match := USER_PATH.fullmatch(path)) and self.command == 'DELETE' and not match[2]:
            user_id = match[1]
            with self.server.config_lock:
                if not conn.execute('SELECT 1 FROM users WHERE id=?', (user_id,)).fetchone():
                    self.json(404, {'error': '订阅不存在。'})
                    return
                conn.execute('DELETE FROM users WHERE id=?', (user_id,))
                if read_settings(conn).get('package_subscription_id') == user_id:
                    conn.execute("DELETE FROM settings WHERE key='package_subscription_id'")
                apply_proxy_config(conn, self.server.config)
                conn.commit()
            self.json(200, {'ok': True})
        elif (match := USER_PATH.fullmatch(path)) and (self.command == 'POST' if match[2] else self.command == 'PATCH'):
            user_id = match[1]
            if match[2]:
                result = conn.execute('UPDATE users SET token=? WHERE id=?', (secrets.token_urlsafe(32), user_id))
            else:
                values = subscription_values(body)
                result = conn.execute('''UPDATE users SET name=:name,speed_mbps=:speed_mbps,quota_bytes=:quota_bytes,
                                      expires_at=:expires_at,enabled=:enabled,rule_mode=:rule_mode WHERE id=:id''',
                                      dict(values, id=user_id))
            conn.commit()
            self.json(200 if result.rowcount else 404, {'ok': True} if result.rowcount else {'error': '订阅不存在。'})
        else:
            self.json(404, {'error': '请求的操作不存在。'})

    def dispatch(self):
        path = urlsplit(self.path).path
        if self.command in ('GET', 'HEAD'):
            asset = {'/': ('web/index.html', 'text/html'), '/assets/app.js': ('web/app.js', 'text/javascript'),
                     '/assets/style.css': ('web/style.css', 'text/css')}.get(path)
            if asset:
                self.file(ROOT / asset[0], asset[1] + '; charset=utf-8')
                return
            if path.startswith('/rules/'):
                self.rules(path)
                return
        with database() as conn:
            if self.command in ('GET', 'HEAD') and (download := SUB_PATH.fullmatch(path)):
                self.download(conn, download)
                return
            if not path.startswith('/api/'):
                self.json(404, {'error': '页面不存在。'})
                return
            if self.command in ('POST', 'PATCH', 'DELETE') and self.headers.get('Origin') != self.server.base:
                self.json(403, {'error': '请求来源无效。'})
                return
            if self.command == 'POST' and path == '/api/login':
                self.login(conn, self.body())
                return
            session = self.session(conn)
            if not session:
                self.json(401, {'error': '请登录。'})
            elif self.command == 'GET' and path.startswith('/api/qr/') and (qr := SUB_PATH.fullmatch(path.removeprefix('/api/qr'))):
                self.subscription_qr(conn, qr)
            elif self.command == 'GET' and path == '/api/state':
                self.list_state(conn, session)
            elif self.command == 'GET' and path == '/api/metrics':
                self.json(200, self.server.metrics.read(read_settings(conn)))
            elif self.command == 'GET' and path == '/api/speedtest':
                self.speedtest_status()
            elif self.command == 'GET' and path == '/api/speedtest/ping':
                self.speedtest_ping()
            elif self.command == 'GET' and path == '/api/speedtest/down':
                self.speedtest_down()
            elif self.command == 'POST' and path == '/api/speedtest/up':
                self.speedtest_up()
            elif self.command in ('POST', 'PATCH', 'DELETE'):
                self.mutate(conn, path, session)
            else:
                self.json(404, {'error': '请求的操作不存在。'})

    def run_request(self):
        try:
            self.dispatch()
        except BadRequest as error:
            self.json(400, {'error': str(error)})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass
        except (sqlite3.Error, subprocess.SubprocessError, OSError):
            print('Panel operation failed', flush=True)
            self.json(500, {'error': '服务器操作失败，请稍后重试。'})

    do_GET = run_request
    do_HEAD = run_request
    do_POST = run_request
    do_PATCH = run_request
    do_DELETE = run_request


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['init', 'serve'])
    args = parser.parse_args()
    configuration = read_config()
    if args.action == 'init':
        initialize(configuration)
    else:
        with PanelServer(configuration) as server:
            server.serve_forever()
