#!/usr/bin/env python3
"""Authenticated loopback SOCKS5 relay with durable per-subscription limits."""

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import functools
import hmac
import ipaddress
import logging
import math
from pathlib import Path
import re
import signal
import socket
import sqlite3
import struct
import time


LISTEN = ("127.0.0.1", 1080)
HANDSHAKE_TIMEOUT = 10
CONNECT_TIMEOUT = 10
WRITE_TIMEOUT = 15
IDLE_TIMEOUT = 180
UDP_PEER_TIMEOUT = 45
POLICY_INTERVAL = 0.5
MAX_CLIENTS = 256
MAX_DNS_QUERIES = 16
MAX_UDP_PEERS = 256
MAX_ASSOCIATION_PEERS = 32
TCP_CHUNK = 64 * 1024
MAX_SQLITE_INTEGER = 2**63 - 1
HOST_LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
IPV6_GLOBAL = ipaddress.ip_network("2000::/3")
IPV6_SPECIAL = tuple(map(ipaddress.ip_network, (
    "2001::/32", "2001:2::/48", "2001:10::/28", "2001:20::/28",
    "2001:db8::/32", "2002::/16", "3fff::/20",
)))
IPV4_SPECIAL = tuple(map(ipaddress.ip_network, ("192.0.0.0/24", "192.88.99.0/24")))
IPV4_SPECIAL_PUBLIC = {ipaddress.ip_address(ip) for ip in ("192.0.0.9", "192.0.0.10")}
POLICY_COLUMNS = "enabled, speed_mbps, quota_bytes, expires_at, upload, download"


class SocksError(Exception):
    def __init__(self, reply=1):
        self.reply = reply


@dataclass(frozen=True)
class Policy:
    enabled: bool
    speed: float | None
    remaining: int | None
    expires_at: int | None

    @property
    def valid(self):
        return self.enabled and (self.expires_at is None or time.time() < self.expires_at)

    @property
    def allows_traffic(self):
        return self.valid and self.remaining != 0


DISABLED = Policy(False, None, 0, None)


def parse_policy(row):
    if row is None:
        return DISABLED
    enabled, speed, quota, expiry, upload, download = row
    if (enabled != 1 or type(upload) is not int or upload < 0
            or type(download) is not int or download < 0
            or (expiry is not None and type(expiry) is not int)
            or (quota is not None and (type(quota) is not int or quota < 0))
            or (speed is not None and (type(speed) not in (int, float)
                                       or not math.isfinite(speed) or speed <= 0))):
        return DISABLED
    remaining = None if quota is None else max(0, quota - upload - download)
    return Policy(True, None if speed is None else speed * 125_000, remaining, expiry)


class Ledger:
    def __init__(self, path):
        self.path = path
        self.worker = ThreadPoolExecutor(max_workers=1, thread_name_prefix="ledger")
        self.db = None

    async def run(self, operation, *args):
        return await asyncio.get_running_loop().run_in_executor(
            self.worker, functools.partial(operation, *args)
        )

    def open(self):
        self.db = sqlite3.connect(self.path.resolve().as_uri() + "?mode=rw", uri=True, timeout=2)
        self.db.execute("PRAGMA synchronous = FULL")
        self.db.execute(f"SELECT id, {POLICY_COLUMNS} FROM users LIMIT 0")

    def close(self):
        if self.db is not None:
            self.db.close()

    def policies(self, ids):
        keys = ",".join("?" for _ in ids)
        rows = self.db.execute(f"SELECT id, {POLICY_COLUMNS} FROM users WHERE id IN ({keys})", ids)
        return {row[0]: parse_policy(row[1:]) for row in rows}

    def reserve(self, user_id, upload, size, packet):
        # Use an immediate transaction so an admin update cannot race the quota check.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute(f"SELECT {POLICY_COLUMNS} FROM users WHERE id = ?", (user_id,)).fetchone()
            policy = parse_policy(row)
            if not policy.allows_traffic:
                return policy, None
            grant = size if policy.remaining is None else min(size, policy.remaining)
            index = 4 if upload else 5
            counter_room = MAX_SQLITE_INTEGER - row[index]
            grant = min(grant, counter_room)
            if (packet and grant < size) or (size and grant == 0):
                return policy if packet else DISABLED, None
            if grant:
                column = "upload" if upload else "download"
                self.db.execute(f"UPDATE users SET {column} = {column} + ? WHERE id = ?", (grant, user_id))
            self.db.commit()
            remaining = None if policy.remaining is None else policy.remaining - grant
            return Policy(policy.enabled, policy.speed, remaining, policy.expires_at), grant
        finally:
            if self.db.in_transaction:
                self.db.rollback()


@dataclass
class Subscriber:
    id: str
    policy: Policy
    tasks: set = field(default_factory=set)
    gate: asyncio.Lock = field(default_factory=asyncio.Lock)
    revision: int = 0
    delivering_final: bool = False

    def disconnect(self):
        for task in self.tasks:
            if not task.cancelling():
                task.cancel()

    async def pace(self, size):
        # The caller holds the same gate for TCP and UDP in both directions.
        loop = asyncio.get_running_loop()
        pending = size
        while pending > 0 and self.policy.allows_traffic:
            rate = self.policy.speed
            if rate is None:
                break
            started = loop.time()
            await asyncio.sleep(min(POLICY_INTERVAL, pending / rate))
            pending -= (loop.time() - started) * rate


def ip_for(host):
    ip = ipaddress.ip_address(host)
    return (ip.ipv4_mapped or ip) if ip.version == 6 else ip


def address_bytes(host, port):
    ip = ipaddress.ip_address(host)
    return bytes((1 if ip.version == 4 else 4,)) + ip.packed + struct.pack("!H", port)


def parse_address(atyp, raw, port):
    if atyp in (1, 4):
        return ip_for(raw), port
    try:
        host = raw.decode("ascii").lower().removesuffix(".")
    except UnicodeDecodeError:
        raise SocksError(8) from None
    if len(host) > 253 or not all(HOST_LABEL.fullmatch(label) for label in host.split(".")):
        raise SocksError(8)
    return host, port


async def read_address(reader, atyp):
    if atyp == 1:
        length = 4
    elif atyp == 4:
        length = 16
    elif atyp == 3:
        length, = await reader.readexactly(1)
    else:
        raise SocksError(8)
    raw = await reader.readexactly(length)
    port, = struct.unpack("!H", await reader.readexactly(2))
    return parse_address(atyp, raw, port)


def parse_udp(data):
    if len(data) < 4 or data[:3] != b"\0\0\0":
        raise SocksError()
    atyp = data[3]
    offset = 4
    if atyp == 1:
        length = 4
    elif atyp == 4:
        length = 16
    elif atyp == 3 and len(data) > 4:
        length = data[4]
        offset += 1
    else:
        raise SocksError(8)
    end = offset + length
    if len(data) < end + 2:
        raise SocksError(8)
    port, = struct.unpack_from("!H", data, end)
    return parse_address(atyp, data[offset:end], port), data[end + 2:]


async def reply(writer, status, address=("0.0.0.0", 0)):
    writer.write(bytes((5, status, 0)) + address_bytes(*address[:2]))
    await asyncio.wait_for(writer.drain(), WRITE_TIMEOUT)


async def first_completed(*operations):
    tasks = [asyncio.create_task(operation) for operation in operations]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in done:
            task.result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


@dataclass
class Activity:
    last: float = field(default_factory=time.monotonic)

    def touch(self):
        self.last = time.monotonic()

    async def idle(self):
        while (remaining := self.last + IDLE_TIMEOUT - time.monotonic()) > 0:
            await asyncio.sleep(remaining)


class Gateway:
    def __init__(self, ledger, password, own_addresses):
        self.ledger = ledger
        self.password = password
        self.own_addresses = own_addresses
        self.clients = set()
        self.subscribers = {}
        self.udp_peer_count = 0
        self.dns_slots = asyncio.Semaphore(MAX_DNS_QUERIES)

    def accept(self, reader, writer):
        if len(self.clients) >= MAX_CLIENTS:
            writer.close()
            return
        task = asyncio.create_task(self.serve(reader, writer))
        self.clients.add(task)
        task.add_done_callback(self.clients.discard)

    def permitted(self, ip, port, kind):
        if ip in self.own_addresses:
            # 仅放行服务器自身公网 IP 的面板端口（TCP 443），其余自身端口仍禁止，
            # 既允许挂着代理访问面板，又不引入回环或内网探测风险。
            return kind == socket.SOCK_STREAM and port == 443
        if not ip.is_global or ip.is_multicast or ip.is_reserved:
            return False
        if ip.version == 6:
            return ip in IPV6_GLOBAL and not any(ip in block for block in IPV6_SPECIAL)
        return ip in IPV4_SPECIAL_PUBLIC or not any(ip in block for block in IPV4_SPECIAL)

    def finished_dns(self, query):
        self.dns_slots.release()
        if not query.cancelled():
            query.exception()

    async def endpoints(self, host, port, kind):
        if port == 0:
            raise SocksError(2)
        if isinstance(host, str):
            try:
                async with asyncio.timeout(CONNECT_TIMEOUT):
                    await self.dns_slots.acquire()
                    query = asyncio.create_task(asyncio.get_running_loop().getaddrinfo(host + ".", port, type=kind))
                    query.add_done_callback(self.finished_dns)
                    # A cancelled waiter cannot cancel an OS resolver already on a thread.
                    records = await asyncio.shield(query)
            except (OSError, TimeoutError):
                raise SocksError(4) from None
            ips = dict.fromkeys(ip_for(address[0]) for _, _, _, _, address in records)
        else:
            ips = (host,)
        endpoints = [(socket.AF_INET if ip.version == 4 else socket.AF_INET6, (str(ip), port))
                     for ip in ips if self.permitted(ip, port, kind)]
        if not endpoints:
            raise SocksError(2)
        return endpoints

    async def connect(self, host, port, kind):
        addresses = await self.endpoints(host, port, kind)
        failure = 4
        for family, address in addresses:
            sock = socket.socket(family, kind)
            try:
                sock.setblocking(False)
                await asyncio.get_running_loop().sock_connect(sock, address)
            except ConnectionRefusedError:
                failure = 5
            except OSError:
                pass
            except BaseException:
                sock.close()
                raise
            else:
                return sock, address
            sock.close()
        raise SocksError(failure)

    async def watch_policies(self):
        while True:
            await asyncio.sleep(POLICY_INTERVAL)
            revisions = {key: (user, user.revision) for key, user in self.subscribers.items()}
            if not revisions:
                continue
            try:
                policies = await self.ledger.run(self.ledger.policies, tuple(revisions))
            except sqlite3.Error:
                for user in self.subscribers.values():
                    user.disconnect()
                continue
            for key, (user, revision) in revisions.items():
                if self.subscribers.get(key) is not user or user.revision != revision:
                    continue
                user.policy = policies.get(key, DISABLED)
                if not user.policy.valid or (user.policy.remaining == 0 and not user.delivering_final):
                    user.disconnect()

    async def authenticate(self, reader, writer):
        version, count = await reader.readexactly(2)
        if version != 5:
            raise SocksError()
        methods = await reader.readexactly(count)
        writer.write(b"\x05\x02" if 2 in methods else b"\x05\xff")
        await writer.drain()
        if 2 not in methods:
            raise SocksError()
        version, length = await reader.readexactly(2)
        if version != 1 or not length:
            raise SocksError()
        raw_user = await reader.readexactly(length)
        length, = await reader.readexactly(1)
        supplied = await reader.readexactly(length)
        policy = DISABLED
        user_id = raw_user.decode("utf-8", errors="replace")
        if b"\x00" not in raw_user and user_id.encode("utf-8") == raw_user and hmac.compare_digest(supplied, self.password):
            policies = await self.ledger.run(self.ledger.policies, (user_id,))
            policy = policies.get(user_id, DISABLED)
        if not policy.allows_traffic:
            writer.write(b"\x01\x01")
            await writer.drain()
            raise SocksError()
        user = self.subscribers.get(user_id)
        if user is None:
            user = Subscriber(user_id, policy)
            self.subscribers[user_id] = user
        if not user.policy.allows_traffic:
            writer.write(b"\x01\x01")
            await writer.drain()
            raise SocksError()
        user.tasks.add(asyncio.current_task())
        writer.write(b"\x01\x00")
        return user

    async def serve(self, reader, writer):
        user = None
        try:
            async with asyncio.timeout(HANDSHAKE_TIMEOUT):
                user = await self.authenticate(reader, writer)
                await writer.drain()
                version, command, reserved, atyp = await reader.readexactly(4)
                try:
                    if version != 5 or reserved != 0:
                        raise SocksError()
                    if command not in (1, 3):
                        raise SocksError(7)
                    host, port = await read_address(reader, atyp)
                except SocksError as error:
                    await reply(writer, error.reply)
                    return
            if command == 1:
                await self.tcp(user, reader, writer, host, port)
            else:
                await self.udp(user, reader, writer, host, port)
        except (SocksError, OSError, EOFError, sqlite3.Error):
            pass
        finally:
            if user is not None:
                user.tasks.discard(asyncio.current_task())
                if not user.tasks:
                    self.subscribers.pop(user.id, None)
            writer.close()

    async def forward(self, user, data, upload, packet, write, drain=None):
        async with user.gate:
            if not user.policy.allows_traffic:
                user.disconnect()
                return 0
            size = len(data)
            if not packet and user.policy.speed is not None:
                size = min(size, max(1, int(min(user.policy.speed * 0.2, TCP_CHUNK))))
            if not packet and user.policy.remaining is not None:
                size = min(size, user.policy.remaining)
            if packet and user.policy.remaining is not None and size > user.policy.remaining:
                return 0
            await user.pace(size)
            if not user.policy.allows_traffic:
                user.disconnect()
                return 0
            policy, grant = await self.ledger.run(self.ledger.reserve, user.id, upload, size, packet)
            user.revision += 1
            user.policy = policy
            if not policy.valid or (grant is None and policy.remaining == 0):
                user.disconnect()
                return 0
            if grant is None:
                return 0
            if policy.remaining != 0:
                write(data[:grant])
                return grant
            user.delivering_final = True
            try:
                write(data[:grant])
                if drain is not None:
                    await asyncio.wait_for(drain(), 1)
            finally:
                user.delivering_final = False
                user.disconnect()
            return grant

    async def tcp(self, user, reader, writer, host, port):
        try:
            async with asyncio.timeout(CONNECT_TIMEOUT):
                sock, _ = await self.connect(host, port, socket.SOCK_STREAM)
        except SocksError as error:
            await reply(writer, error.reply)
            return
        except TimeoutError:
            await reply(writer, 4)
            return
        try:
            target_reader, target_writer = await asyncio.open_connection(sock=sock)
        except BaseException:
            sock.close()
            raise
        try:
            await reply(writer, 0, target_writer.get_extra_info("sockname"))
            activity = Activity()

            async def pump(source, destination, upload):
                while data := await source.read(TCP_CHUNK):
                    pending = memoryview(data)
                    while pending:
                        count = await self.forward(user, pending, upload, False, destination.write, destination.drain)
                        if not count:
                            return
                        activity.touch()
                        await asyncio.wait_for(destination.drain(), WRITE_TIMEOUT)
                        pending = pending[count:]
                if destination.can_write_eof():
                    destination.write_eof()

            async def exchange():
                pumps = [asyncio.create_task(pump(reader, target_writer, True)),
                         asyncio.create_task(pump(target_reader, writer, False))]
                try:
                    await asyncio.gather(*pumps)
                finally:
                    for task in pumps:
                        task.cancel()
                    await asyncio.gather(*pumps, return_exceptions=True)

            await first_completed(exchange(), activity.idle())
        finally:
            target_writer.close()

    async def udp(self, user, reader, writer, host, port):
        control_host = writer.get_extra_info("peername")[0]
        # sing-box puts the remote destination here and uses a fresh UDP source
        # socket. A conventional SOCKS client can still declare its local port.
        declares_source = not isinstance(host, str) and (host.is_unspecified or str(host) == control_host)
        association = Association(self, user, control_host, port if declares_source else 0)
        try:
            await reply(writer, 0, association.sock.getsockname())
            await first_completed(reader.read(1), association.receive(), association.activity.idle())
        finally:
            await association.close()


@dataclass
class Peer:
    sock: socket.socket
    address: tuple
    task: asyncio.Task | None = None
    last: float = field(default_factory=time.monotonic)


class Association:
    def __init__(self, gateway, user, host, port):
        self.gateway = gateway
        self.user = user
        self.host = host
        self.port = port
        self.activity = Activity()
        self.peers = {}
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            self.sock.setblocking(False)
            self.sock.bind((host, 0))
        except OSError:
            self.sock.close()
            raise

    async def receive(self):
        loop = asyncio.get_running_loop()
        while True:
            data, source = await loop.sock_recvfrom(self.sock, 65_535)
            if source[0] != self.host or (self.port and source[1] != self.port):
                continue
            try:
                destination, payload = parse_udp(data)
            except SocksError:
                continue
            if not self.port:
                self.port = source[1]
            peer = self.peers.get(destination)
            if peer is None:
                peer = await self.open_peer(destination)
                if peer is None:
                    continue
            try:
                count = await self.gateway.forward(self.user, payload, True, True, peer.sock.send)
                if count or not payload:
                    self.activity.touch()
                    peer.last = self.activity.last
            except OSError:
                peer.task.cancel()

    async def open_peer(self, destination):
        if len(self.peers) >= MAX_ASSOCIATION_PEERS or self.gateway.udp_peer_count >= MAX_UDP_PEERS:
            return None
        self.gateway.udp_peer_count += 1
        try:
            async with asyncio.timeout(CONNECT_TIMEOUT):
                sock, address = await self.gateway.connect(*destination, socket.SOCK_DGRAM)
        except (SocksError, OSError):
            self.gateway.udp_peer_count -= 1
            return None
        except BaseException:
            self.gateway.udp_peer_count -= 1
            raise
        peer = Peer(sock, address)
        self.peers[destination] = peer
        peer.task = asyncio.create_task(self.receive_peer(destination, peer))
        return peer

    async def receive_peer(self, destination, peer):
        loop = asyncio.get_running_loop()
        header = b"\0\0\0" + address_bytes(*peer.address)

        def send(payload):
            self.sock.sendto(header + payload, (self.host, self.port))

        try:
            while True:
                try:
                    payload = await asyncio.wait_for(loop.sock_recv(peer.sock, 65_535), UDP_PEER_TIMEOUT)
                except TimeoutError:
                    if time.monotonic() - peer.last >= UDP_PEER_TIMEOUT:
                        return
                    continue
                if len(header) + len(payload) > 65_507:
                    continue
                count = await self.gateway.forward(self.user, payload, False, True, send)
                if count or not payload:
                    self.activity.touch()
                    peer.last = self.activity.last
        except (OSError, sqlite3.Error):
            pass
        finally:
            peer.sock.close()
            self.peers.pop(destination, None)
            self.gateway.udp_peer_count -= 1

    async def close(self):
        self.sock.close()
        tasks = [peer.task for peer in self.peers.values()]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


async def serve(args, password):
    ledger = Ledger(args.state)
    gateway = Gateway(ledger, password, set(args.public_ip))
    try:
        await ledger.run(ledger.open)
        server = await asyncio.start_server(gateway.accept, *LISTEN, limit=TCP_CHUNK)
        monitor = asyncio.create_task(gateway.watch_policies())
        stopped = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stopped.set)
            except NotImplementedError:
                pass
        async with server:
            logging.info("SOCKS5 relay listening on 127.0.0.1:1080")
            try:
                await stopped.wait()
            finally:
                server.close()
                clients = tuple(gateway.clients)
                monitor.cancel()
                for task in clients:
                    task.cancel()
                await asyncio.gather(monitor, *clients, return_exceptions=True)
    finally:
        await ledger.run(ledger.close)
        ledger.worker.shutdown()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--secret-file", type=Path, required=True)
    parser.add_argument("--public-ip", type=ip_for, default=[], action="append")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    try:
        password = args.secret_file.read_bytes().rstrip(b"\r\n")
        if not 1 <= len(password) <= 255 or b"\r" in password or b"\n" in password:
            parser.error("the relay secret must be one line of 1 to 255 bytes")
        asyncio.run(serve(args, password))
    except KeyboardInterrupt:
        return
    except (OSError, sqlite3.Error):
        logging.error("Relay startup or shutdown failed. Check the database, secret file, and loopback listener.")
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
