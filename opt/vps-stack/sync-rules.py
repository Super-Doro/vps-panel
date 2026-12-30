#!/usr/bin/env python3
"""Mirror a complete Loyalsoldier/clash-rules release for a static HTTPS server."""

import argparse
from datetime import datetime, timezone
import fcntl
import hashlib
from http.client import HTTPException
from io import BytesIO
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import sys
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import uuid4


UPSTREAM = "https://github.com/Loyalsoldier/clash-rules"
BRANCH_URL = "https://api.github.com/repos/Loyalsoldier/clash-rules/branches/release"
RAW_URL = "https://raw.githubusercontent.com/Loyalsoldier/clash-rules"
CDN_URL = "https://cdn.jsdelivr.net/gh/Loyalsoldier/clash-rules@"
RULES = {
    "direct.txt": "domain",
    "proxy.txt": "domain",
    "reject.txt": "domain",
    "private.txt": "domain",
    "apple.txt": "domain",
    "icloud.txt": "domain",
    "google.txt": "domain",
    "gfw.txt": "domain",
    "tld-not-cn.txt": "domain",
    "telegramcidr.txt": "ipcidr",
    "lancidr.txt": "ipcidr",
    "cncidr.txt": "ipcidr",
    "applications.txt": "classical",
}
METADATA_LIMIT = 128 * 1024
FILE_LIMIT = 32 * 1024 * 1024
TOTAL_LIMIT = 64 * 1024 * 1024
NETWORK_BUDGET = 150
REQUEST_TIMEOUT = 15
RETRY_ATTEMPTS = 4
RETRY_BASE_DELAY = 0.5
RETRYABLE_STATUS = frozenset((429, 500, 502, 503, 504))
KEEP_GENERATIONS = 3
COMMIT_ID = re.compile(r"[a-f0-9]{40}")
GENERATION_NAME = re.compile(r"[a-f0-9]{40}-[a-f0-9]{32}")
STAGE_NAME = re.compile(r"\.sync-[a-f0-9]{32}")
DOMAIN = re.compile(r"(?:\+\.)?[-_A-Za-z0-9]+(?:\.[-_A-Za-z0-9]+)*")
CIDR = re.compile(r"[0-9A-Fa-f.:]+/[0-9]{1,3}")
PROCESS = re.compile(r"PROCESS-NAME,[-_.%()+ A-Za-z0-9]+")


def fetch(url, limit, deadline, etag=None, fallback=None):
    headers = {"User-Agent": "vps-rules-sync/1"}
    if etag:
        headers["If-None-Match"] = etag

    sources = (url, fallback) if fallback else (url,)
    last_error = None
    for source in sources:
        for attempt in range(RETRY_ATTEMPTS):
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError("upstream sync time limit exceeded")

            request = Request(source, headers=headers)
            try:
                response = urlopen(request, timeout=min(REQUEST_TIMEOUT, remaining))
            except HTTPError as error:
                code = error.code
                error.close()
                if code == 304 and etag:
                    return None, etag
                last_error = error
                if code in RETRYABLE_STATUS and attempt + 1 < RETRY_ATTEMPTS:
                    sleep(min(RETRY_BASE_DELAY * 2 ** attempt, max(0, remaining)))
                    continue
                break
            except (URLError, HTTPException) as error:
                last_error = error
                if attempt + 1 < RETRY_ATTEMPTS:
                    sleep(min(RETRY_BASE_DELAY * 2 ** attempt, max(0, remaining)))
                    continue
                break

            with response:
                if response.status != 200 or response.geturl() != source:
                    raise ValueError(f"unexpected upstream response for {source}")

                length_header = response.headers.get("Content-Length")
                length = int(length_header) if length_header is not None else None
                if length is not None and not 0 <= length <= limit:
                    raise ValueError(f"upstream file exceeds the size limit: {source}")

                content = bytearray()
                while True:
                    if monotonic() >= deadline:
                        raise TimeoutError("upstream sync time limit exceeded")
                    chunk = response.read1(min(65536, limit - len(content) + 1))
                    if not chunk:
                        break
                    content.extend(chunk)
                    if len(content) > limit:
                        raise ValueError(f"upstream file exceeds the size limit: {source}")

                if length is not None and len(content) != length:
                    raise ValueError(f"incomplete upstream response for {source}")
                return bytes(content), response.headers.get("ETag")
    raise last_error


def release_commit(deadline, etag):
    content, new_etag = fetch(BRANCH_URL, METADATA_LIMIT, deadline, etag)
    if content is None:
        return None

    branch = json.loads(content)
    commit = branch["commit"]
    commit_id = commit["sha"]
    if branch["name"] != "release" or not COMMIT_ID.fullmatch(commit_id):
        raise ValueError("invalid upstream release commit")
    committed_at = commit["commit"]["committer"]["date"]
    timestamp = datetime.fromisoformat(committed_at.replace("Z", "+00:00"))
    if timestamp.tzinfo is None:
        raise ValueError("upstream commit timestamp is missing its timezone")
    return commit_id, committed_at, new_etag


def validate_rules(filename, behavior, content):
    # The upstream generator emits a two-space YAML block sequence. Domain and
    # CIDR scalars are quoted. The maintained process list uses plain scalars.
    lines = BytesIO(content)
    if lines.readline().rstrip(b"\r\n") != b"payload:":
        raise ValueError(f"{filename} is missing the payload header")

    count = 0
    for number, raw_line in enumerate(lines, start=2):
        line = raw_line.rstrip(b"\r\n").decode("ascii")
        if not line.strip(" "):
            continue
        if not line.startswith("  - "):
            raise ValueError(f"{filename}, line {number}: expected a payload entry")

        entry = line[4:]
        if behavior == "classical":
            valid = PROCESS.fullmatch(entry) and entry.removeprefix("PROCESS-NAME,").strip()
        else:
            pattern = DOMAIN if behavior == "domain" else CIDR
            quote = entry[:1]
            valid = quote in ("'", '"') and entry[-1:] == quote and pattern.fullmatch(entry[1:-1])
        if not valid:
            raise ValueError(f"{filename}, line {number}: invalid {behavior} entry")

        if behavior == "ipcidr":
            try:
                ipaddress.ip_network(entry[1:-1])
            except ValueError as error:
                raise ValueError(f"{filename}, line {number}: {error}") from error
        count += 1

    if not count:
        raise ValueError(f"{filename} has an empty payload")
    return count


def current_manifest(output):
    current = output / "current"
    if not current.is_symlink():
        return None

    target = current.readlink()
    if target.parent != Path("generations") or not GENERATION_NAME.fullmatch(target.name):
        return None
    generation = output / target
    if generation.is_symlink():
        return None

    try:
        with (generation / "manifest.json").open("rb") as stream:
            manifest = json.loads(stream.read(METADATA_LIMIT))
        if manifest["upstream_commit"] != target.name[:40]:
            return None
        if set(manifest["files"]) != set(RULES):
            return None
        for filename, behavior in RULES.items():
            path = generation / filename
            info = manifest["files"][filename]
            if (
                info["behavior"] != behavior
                or not isinstance(info["entries"], int)
                or info["entries"] <= 0
                or path.is_symlink()
                or not path.is_file()
                or not 0 < path.stat().st_size == info["bytes"] <= FILE_LIMIT
                or hashlib.sha256(path.read_bytes()).hexdigest() != info["sha256"]
            ):
                return None
        etag = manifest.get("upstream_etag")
        if etag is not None and (
            not isinstance(etag, str) or not re.fullmatch(r"[\x20-\x7e]{1,256}", etag)
        ):
            return None
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    return manifest


def write_public_file(path, content):
    path.write_bytes(content)
    path.chmod(0o644)


def publish(output, generations, release, deadline):
    commit_id, committed_at, etag = release
    token = uuid4().hex
    work = generations / f".sync-{token}"
    work.mkdir(mode=0o700)
    generation_name = f"{commit_id}-{token}"
    new_generation = generations / generation_name

    try:
        rules = work / "rules"
        rules.mkdir()
        files = {}
        total_bytes = 0
        for filename, behavior in RULES.items():
            url = f"{RAW_URL}/{commit_id}/{filename}"
            fallback = f"{CDN_URL}{commit_id}/{filename}"
            content, _ = fetch(url, min(FILE_LIMIT, TOTAL_LIMIT - total_bytes), deadline, fallback=fallback)
            entries = validate_rules(filename, behavior, content)
            write_public_file(rules / filename, content)
            total_bytes += len(content)
            files[filename] = {
                "behavior": behavior,
                "bytes": len(content),
                "entries": entries,
                "sha256": hashlib.sha256(content).hexdigest(),
            }

        manifest = {
            "upstream": UPSTREAM,
            "upstream_branch": "release",
            "upstream_commit": commit_id,
            "upstream_committed_at": committed_at,
            "upstream_etag": etag,
            "synced_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "files": files,
        }
        write_public_file(rules / "manifest.json", (json.dumps(manifest, indent=2) + "\n").encode())
        rules.chmod(0o755)

        link = work / "current"
        link.symlink_to(Path("generations") / generation_name, target_is_directory=True)
        rules.rename(new_generation)
        try:
            os.replace(link, output / "current")
        except OSError:
            remove_directory(new_generation)
            raise
    finally:
        remove_directory(work)

    return generation_name


def remove_directory(directory):
    try:
        shutil.rmtree(directory)
    except OSError as error:
        print(f"rules sync cleanup: {error}", file=sys.stderr)


def prune(generations, current_name):
    candidates = [
        path for path in generations.iterdir()
        if path.name != current_name
        and GENERATION_NAME.fullmatch(path.name)
        and not path.is_symlink()
        and path.is_dir()
    ]
    candidates.sort(key=lambda path: path.stat().st_mtime_ns, reverse=True)
    for old in candidates[KEEP_GENERATIONS - 1:]:
        remove_directory(old)


def sync(output):
    output.mkdir(mode=0o755, parents=True, exist_ok=True)
    with (output / ".sync.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Rules sync is already running.")
            return

        generations = output / "generations"
        if generations.is_symlink():
            raise ValueError(f"expected a directory at {generations}")
        generations.mkdir(mode=0o755, exist_ok=True)
        generations.chmod(0o755)
        for path in generations.iterdir():
            if STAGE_NAME.fullmatch(path.name) and not path.is_symlink() and path.is_dir():
                remove_directory(path)

        current = current_manifest(output)
        deadline = monotonic() + NETWORK_BUDGET
        release = release_commit(deadline, current.get("upstream_etag") if current else None)
        if release is None or (current and release[0] == current["upstream_commit"]):
            print(f"Rules already current at {current['upstream_commit']}.")
        else:
            generation_name = publish(output, generations, release, deadline)
            print(f"Published {len(RULES)} rule sets from {release[0]}.")
            try:
                prune(generations, generation_name)
            except OSError as error:
                print(f"rules sync cleanup: {error}", file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o022)
    try:
        sync(args.output.resolve())
    except (OSError, ValueError, KeyError, TypeError, AttributeError, HTTPException) as error:
        print(f"Rules sync failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
