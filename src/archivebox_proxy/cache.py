"""Content-addressed bodies and rebuildable metadata, independent of ArchiveBox."""

import base64
import fcntl
import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import parse_qsl, urldefrag, urlsplit

DAY = 86400
HOP = {
    "connection",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "trailer",
}


def headers(message):
    return [
        (
            h["name"],
            # Proxelar serializes valid UTF-8 directly and other bytes as
            # base64. Normalize both into a reversible byte representation.
            h["value"].encode("utf8").decode("latin1")
            if "value" in h
            else base64.b64decode(h["value_base64"]).decode("latin1"),
        )
        for h in message.get("headers", [])
    ]


def body(message):
    value = message.get("body", [])
    return base64.b64decode(value) if isinstance(value, str) else bytes(value)


def fingerprint(request, key_headers=("range", "accept-encoding", "content-type")):
    # Framing and cache directives do not select a representation. Preserve all
    # other headers so shared clients cannot receive another identity's response.
    # Personal archive replay retains its existing selected-header behavior.
    fields = headers(request)
    # HTTP/2 carries authority outside the ordinary headers. Match the same
    # effective Host across transports, while preserving explicit Host overrides.
    if not any(name.lower() == "host" for name, _ in fields):
        fields.append(("host", urlsplit(request["uri"]).netloc))
    connection = {
        item.strip().lower()
        for k, v in fields
        if k.lower() == "connection"
        for item in v.split(",")
    }
    omitted = HOP | connection | {"content-length", "cache-control", "pragma"}
    parts = [
        request["method"],
        urldefrag(request["uri"])[0],
        hashlib.sha256(body(request)).hexdigest(),
    ]
    if key_headers == "*":
        parts.append(
            sorted(
                ((k.lower(), v) for k, v in fields if k.lower() not in omitted),
                key=lambda field: field[0],
            )
        )
    else:
        hs = {k.lower(): v for k, v in fields}
        parts += [hs.get(k, "") for k in key_headers]
    return hashlib.sha256(json.dumps(parts, ensure_ascii=True).encode()).hexdigest()


def response_headers(fields, length, method="GET", status=200):
    # A capture contains dechunked body bytes. Transfer framing must be generated
    # anew, while Content-Encoding remains valid for the stored encoded payload.
    connection = {
        v.strip().lower()
        for k, value in fields
        if k.lower() == "connection"
        for v in value.split(",")
    }
    result = [
        (k, v)
        for k, v in fields
        if k.lower() not in HOP | connection | {"content-length"}
        and not k.startswith(":")
    ]
    if status == 204:
        # 204 has no representation or framing fields, including a zero length.
        # HTTP/1 serializers reject it even if HTTP/2 tolerated the same cache row.
        return result
    if method != "HEAD":
        result.append(("Content-Length", str(length)))
    else:
        result += [(k, v) for k, v in fields if k.lower() == "content-length"]
    return result


def complete_response(status, fields, size, method="GET"):
    # Validate the encoded bytes before replacing transfer framing. Otherwise a
    # cancelled video download gets a new, shorter Content-Length and looks valid.
    if method == "HEAD" or status in (204, 205, 304):
        return size == 0
    for name, value in fields:
        if name.lower() == "content-length":
            for length in value.split(","):
                if not length.strip().isdecimal() or int(length) != size:
                    return False
        elif name.lower() == "content-range" and status == 206:
            match = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+|\*)", value, re.IGNORECASE)
            if not match:
                return False
            start, end = int(match[1]), int(match[2])
            if end < start or end - start + 1 != size:
                return False
            if match[3] != "*" and end >= int(match[3]):
                return False
    return True


def expiry(fields, now, minimum=DAY, *, respect_headers=False, status=200):
    hs = {k.lower(): v for k, v in fields}
    # Origins commonly split max-age and public into separate header fields.
    # Treat them as one field list; a dict alone would silently lose max-age.
    cache_control = ",".join(v for k, v in fields if k.lower() == "cache-control")
    ages = [
        int(n)
        for n in re.findall(
            r'(?:^|[,\s])(?:s-maxage|max-age)\s*=\s*"?(\d+)',
            cache_control,
            re.IGNORECASE,
        )
    ]
    age = hs.get("age", "0")
    lifetime = max(ages, default=0) - (int(age) if age.isdecimal() else 0)
    try:
        lifetime = max(lifetime, parsedate_to_datetime(hs["expires"]).timestamp() - now)
    except (KeyError, ValueError, TypeError, OverflowError):
        pass
    expires = now + max(minimum, lifetime)
    if not respect_headers:
        return expires
    directives = {
        item.partition("=")[0].strip().lower() for item in cache_control.split(",")
    }
    # CI must revisit session/control responses instead of replaying credentials
    # that no longer work. Personal archive mode retains its existing policy.
    if directives & {"no-store", "no-cache", "private"} or any(
        item.strip() == "*"
        for name, value in fields
        if name.lower() == "vary"
        for item in value.split(",")
    ):
        return now
    shared_ages = [
        int(value)
        for value in re.findall(
            r'(?:^|[,\s])s-maxage\s*=\s*"?(\d+)', cache_control, re.IGNORECASE
        )
    ]
    strict_ages = shared_ages or ages
    if len(set(strict_ages)) > 1:
        return now  # Conflicting freshness directives cannot prove a fresh entry.
    if strict_ages:
        # Date keeps existing entries honest when strict caching is enabled on
        # a previously populated archive, and avoids resetting age on every HIT.
        age_seconds = int(age) if age.isdecimal() else 0
        try:
            age_seconds = max(
                age_seconds, now - parsedate_to_datetime(hs["date"]).timestamp()
            )
        except (KeyError, ValueError, TypeError, OverflowError):
            pass
        expires = now + max(0, strict_ages[0] - age_seconds)
    elif "expires" in hs:
        expires = now + max(0, lifetime)
    if "x-xet-token-expiration" in hs:
        value = hs["x-xet-token-expiration"]
        if not re.fullmatch(r"[0-9]{1,12}", value):
            return now
        expires = min(expires, int(value))
    if 300 <= status < 400 and "location" in hs:
        # A long-lived redirect can point at a short-lived signed download URL.
        # Expire the redirect itself; the downloaded object's bytes stay useful.
        try:
            query = {
                key.lower(): value
                for key, value in parse_qsl(urlsplit(hs["location"]).query)
            }
            if "sig" in query:
                deadline = datetime.fromisoformat(query["se"])
                if deadline.tzinfo is None:
                    return now
                expires = min(expires, deadline.timestamp())
            for prefix in ("x-amz-", "x-goog-"):
                if prefix + "signature" in query:
                    started = datetime.strptime(
                        query[prefix + "date"], "%Y%m%dT%H%M%SZ"
                    ).replace(tzinfo=UTC)
                    lifetime = query[prefix + "expires"]
                    if not re.fullmatch(r"[0-9]{1,12}", lifetime):
                        return now
                    expires = min(expires, started.timestamp() + int(lifetime))
            if (
                "signature" in query
                and {"googleaccessid", "awsaccesskeyid"} & query.keys()
            ):
                expires = min(expires, int(query["expires"]))
        except (KeyError, ValueError, OverflowError, OSError):
            return now
    return expires


class Cache:
    def __init__(
        self, directory, max_bytes=50 * 1024**3, ttl=DAY, *, respect_headers=False
    ):
        self.root = Path(directory).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.blobs = self.root / "bodies"
        self.blobs.mkdir(exist_ok=True)
        self.max_bytes = max_bytes
        self.ttl = ttl
        self.respect_headers = respect_headers
        self.lock = threading.RLock()
        self.files_lock = threading.RLock()
        self.db = sqlite3.connect(self.root / "cache.sqlite3", check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        # Response metadata is disposable. Avoid durable journal flushes for a
        # cache that can fetch missing entries again after a crash.
        self.db.execute("PRAGMA synchronous=OFF")
        self.used = {}
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS responses (key TEXT PRIMARY KEY, filename TEXT, status INTEGER, headers TEXT, size INTEGER, expires REAL, used REAL)"
        )
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS queue (url TEXT PRIMARY KEY, due REAL, submitted REAL, error TEXT)"
        )
        if self.db.execute("PRAGMA user_version").fetchone()[0] < 1:
            # Old writers replaced the original Content-Length with the captured
            # prefix length. Those rows cannot prove completion, even for 200s.
            # Only disposable response metadata is invalidated; queued work and
            # the independent ArchiveBox collection remain untouched.
            self.db.execute("DELETE FROM responses")
            self.db.execute("PRAGMA user_version=1")
        self.db.commit()

    def get(self, key, historical=False, method="GET", *, open_body=False):
        # Publication, opening, and eviction are serialized separately from the
        # database. Large writes never take either lock. An opened replay
        # stays readable if later eviction unlinks its body.
        with self.files_lock:
            with self.lock:
                row = self.db.execute(
                    "SELECT filename,status,headers,size,expires FROM responses WHERE key=?",
                    (key,),
                ).fetchone()
            if not row:
                return None
            now = time.time()
            path = self.blobs / row[0]
            fields = json.loads(row[2])
            deadline = None if historical else row[4]
            if self.respect_headers and not historical:
                deadline = min(
                    deadline,
                    expiry(fields, now, self.ttl, respect_headers=True, status=row[1]),
                )
            if deadline is not None and deadline <= now:
                return None
            stream = None
            try:
                stream = path.open("rb")
                valid = os.fstat(stream.fileno()).st_size == row[
                    3
                ] and complete_response(row[1], fields, row[3], method)
            except OSError:
                valid = False
            if not valid:
                if stream is not None:
                    stream.close()
                with self.lock:
                    self.db.execute("DELETE FROM responses WHERE key=?", (key,))
                    self.db.commit()
                return None
            with self.lock:
                # Approximate recency is enough for eviction. Bound bookkeeping
                # independently of total cache size and write it in prune's batch.
                self.used[key] = now
                if len(self.used) > 4096:
                    self.used.pop(next(iter(self.used)))
            result = {
                "path": path,
                "status": row[1],
                "headers": fields,
                "size": row[3],
            }
            if open_body:
                result["stream"] = stream
                # Python decides matching/freshness; native replay may reuse
                # this metadata briefly without synchronizing each cache hit.
                result["cache"] = {"filename": row[0], "deadline": deadline}
            else:
                stream.close()
            return result

    @contextmanager
    def stage(self):
        # Acquire the advisory lock before prune can see the new file. The same
        # staging inode can receive a streamed capture and then be published,
        # avoiding a second complete disk copy. SIGKILL releases the lock so
        # ordinary pruning can remove an abandoned file after a restart.
        with ExitStack() as cleanup:
            with self.files_lock:
                staged = cleanup.enter_context(
                    tempfile.NamedTemporaryFile(
                        dir=self.root, prefix=".tmp-", delete=False
                    )
                )
                cleanup.callback(Path(staged.name).unlink, missing_ok=True)
                fcntl.flock(staged.fileno(), fcntl.LOCK_EX)
            yield staged

    def put(self, key, status, fields, payload, method="GET", *, staged=False):
        stream = hasattr(payload, "read")
        if staged:
            # Adoption is explicit: ordinary caller-owned files must never be
            # renamed or deleted. Only a matching open staging inode is eligible.
            temp = Path(payload.name) if stream else None
            if (
                temp is None
                or temp.parent != self.root
                or not temp.name.startswith(".tmp-")
                or not os.path.samestat(temp.stat(), os.fstat(payload.fileno()))
            ):
                raise ValueError("Payload is not an open cache staging file")
            payload.flush()
        size = os.fstat(payload.fileno()).st_size if stream else len(payload)
        if (
            status < 200
            or status == 304
            or not complete_response(status, fields, size, method)
        ):
            return False
        now = time.time()
        expires = expiry(
            fields, now, self.ttl, respect_headers=self.respect_headers, status=status
        )
        if self.respect_headers and expires <= now:
            return False
        if stream:
            payload.seek(0)
            name = hashlib.file_digest(payload, "sha256").hexdigest()
            payload.seek(0)
        else:
            name = hashlib.sha256(payload).hexdigest()
        path = self.blobs / name
        metadata = (
            key,
            name,
            status,
            json.dumps(response_headers(fields, size, method, status)),
            size,
            expires,
            now,
        )
        with ExitStack() as staging:
            with self.files_lock:
                # Content-addressed bodies are immutable. A second URL or concurrent
                # capture may reuse the bytes without another disk write.
                if path.is_file() and path.stat().st_size == size:
                    with self.lock:
                        self.db.execute(
                            "INSERT OR REPLACE INTO responses VALUES (?,?,?,?,?,?,?)",
                            metadata,
                        )
                        self.db.commit()
                    return True
                f = payload if staged else staging.enter_context(self.stage())
            # Staging files live outside bodies/ so pruning cannot remove an active
            # writer. Publish complete bytes and metadata together under files_lock;
            # disk writes never hold SQLite's lock or a transaction.
            temp = Path(f.name)
            try:
                if not staged:
                    if stream:
                        shutil.copyfileobj(payload, f, 128 * 1024)
                    else:
                        f.write(payload)
                f.flush()
                with self.files_lock:
                    # A concurrent writer may have published the same digest
                    # while this one staged it; keep that existing complete file.
                    if not path.is_file() or path.stat().st_size != size:
                        os.replace(temp, path)
                    with self.lock:
                        self.db.execute(
                            "INSERT OR REPLACE INTO responses VALUES (?,?,?,?,?,?,?)",
                            metadata,
                        )
                        self.db.commit()
            finally:
                temp.unlink(missing_ok=True)
        return True

    def prune(self):
        with self.files_lock:
            with self.lock:
                self.db.executemany(
                    "UPDATE responses SET used=? WHERE key=?",
                    [(used, key) for key, used in self.used.items()],
                )
                self.used.clear()
                self.db.commit()
                rows = self.db.execute(
                    "SELECT key,filename,size,status,headers FROM responses ORDER BY used DESC"
                ).fetchall()
            kept, used, remove = set(), 0, []
            for key, name, size, status, fields in rows:
                extra = 0 if name in kept else size
                path = self.blobs / name
                # The legacy table has no request method. Empty HEAD bodies may
                # legitimately retain a representation's nonzero declared size;
                # get() checks them against the actual request method on replay.
                valid = complete_response(
                    status, json.loads(fields), size, "HEAD" if size == 0 else "GET"
                )
                if (
                    not valid
                    or not path.is_file()
                    or path.stat().st_size != size
                    or used + extra > self.max_bytes
                ):
                    remove.append((key,))
                else:
                    kept.add(name)
                    used += extra
            with self.lock:
                self.db.executemany("DELETE FROM responses WHERE key=?", remove)
                self.db.commit()
            # Publication cannot race this unlink phase; bulk writes are still
            # free to continue into their separate staging files.
            for path in self.blobs.iterdir():
                if path.name not in kept:
                    path.unlink(missing_ok=True)
            for path in self.root.glob(".tmp-*"):
                try:
                    with path.open("rb") as staged:
                        try:
                            fcntl.flock(staged.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                        except BlockingIOError:
                            continue  # A live writer still owns its staging file.
                        path.unlink(missing_ok=True)
                except FileNotFoundError:
                    pass  # The writer completed before cleanup opened the file.

    def enqueue(self, url, delay=10):
        with self.lock:
            self.db.execute(
                "INSERT INTO queue (url,due,submitted,error) VALUES (?,?,NULL,NULL) "
                "ON CONFLICT(url) DO UPDATE SET due=excluded.due,submitted=NULL,error=NULL "
                "WHERE (queue.submitted < ? OR queue.error IS NOT NULL) AND "
                "(queue.error IS NULL OR (queue.error NOT LIKE 'claimed by %' AND "
                "queue.error != 'started; inspect hooks.jsonl before resubmitting'))",
                (url, time.time() + delay, time.time() - DAY),
            )
            self.db.commit()

    def close(self):
        self.db.close()
