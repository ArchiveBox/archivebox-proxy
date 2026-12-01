"""Local controller for Proxelar's interception events and replay responses."""

import asyncio
import base64
import ipaddress
import json
import logging
import os
import secrets
import time
from collections import Counter
from contextlib import ExitStack
from urllib.parse import urlsplit

from aiohttp import web

from .archive import Archive
from .cache import (
    Cache,
    body,
    complete_response,
    fingerprint,
    headers,
    response_headers,
)
from .hooks import append_log

LOG = logging.getLogger(__name__)


class Controller:
    def __init__(
        self,
        directory,
        token,
        *,
        archive=None,
        policy="auto",
        worker_policy=None,
        public_only=False,
        max_bytes=50 * 1024**3,
        cache_ttl=86400,
        cache_respect_headers=False,
        cache_key_headers=("range", "accept-encoding", "content-type"),
        cache_exclude=None,
        body_limit=64 * 1024**2,
        record=True,
        caching=True,
        replay=True,
        hooks=(),
        hook_env=None,
        hook_cwd=None,
    ):
        self.cache = Cache(
            directory, max_bytes, cache_ttl, respect_headers=cache_respect_headers
        )
        self.cache_key_headers, self.cache_exclude = (
            cache_key_headers,
            cache_exclude,
        )
        self.pending = {}
        self.archive = Archive(archive, self.cache.root / "archive-index.sqlite3")
        self.token, self.policy = token, policy
        self.worker_policy = worker_policy or policy
        self.public_only = public_only
        self.record, self.caching, self.archive_replay = record, caching, replay
        # Non-HTTP protocol events retain their existing envelope limit.
        # HTTP bodies arrive separately in bounded chunks, not JSON buffers.
        self.body_limit = body_limit
        self.event_limit = max(512 * 1024**2, body_limit * 3 + 1024**2)
        self.hooks, self.hook_env, self.hook_cwd = hooks, hook_env, hook_cwd
        self.log_lock = asyncio.Lock()
        self.stats = Counter()
        self.base = ""
        self.log = self.cache.root / "navigations.jsonl"

    async def log_event(self, path, event):
        # Serialize rotation without doing filesystem work on the network loop.
        async with self.log_lock:
            await asyncio.to_thread(
                lambda: append_log(path, (json.dumps(event) + "\n").encode())
            )

    async def lookup(self, req):
        # Native request inspection is capped at 64 KiB. Parsing and hashing
        # this bounded envelope inline avoids two executor wakeups on every HIT.
        envelope = json.loads(await req.read())
        request = envelope["request"]
        policy = self.worker_policy if envelope.get("worker") else self.policy
        if request["uri"] in (
            "http://archivebox-proxy.localhost/health",
            "https://archivebox-proxy.localhost/health",
        ):
            # Exercise the listener, TLS, and controller even on an offline
            # worker, without depending on an origin or a prewarmed cache key.
            return web.json_response({"health": True})
        if self.public_only:
            target = urlsplit(request["uri"])
            host = (target.hostname or "").rstrip(".").lower()
            allowed = target.scheme in ("http", "https") and target.port in (
                None,
                80,
                443,
            )
            allowed &= not (
                host == "localhost"
                or host.endswith((".localhost", ".local", ".internal", ".home.arpa"))
            )
            try:
                address = ipaddress.ip_address(host)
                allowed &= address.is_global and not address.is_multicast
            except ValueError:
                pass  # The deployment firewall filters the address actually dialed.
            if not allowed:
                return web.json_response(
                    {
                        "block": True,
                        "status": 403,
                        "error": "Public web destinations only",
                    }
                )
        source = "worker" if envelope.get("worker") else "visitor"
        request_id = envelope.get("id", "-")
        hs = {k.lower(): v for k, v in headers(request)}
        record_navigation = (
            self.record
            and not envelope.get("worker")
            and hs.get("sec-fetch-mode") == "navigate"
            and hs.get("sec-fetch-dest") == "document"
        )
        if record_navigation:
            if self.hooks:
                await asyncio.to_thread(self.cache.enqueue, request["uri"])
            await self.log_event(
                self.log,
                {
                    "time": time.time(),
                    "url": request["uri"],
                    "method": request["method"],
                },
            )
        # Upgrade streams are handled by Proxelar, never replayed as a cached 101.
        if (
            hs.get("upgrade", "").lower() == "websocket"
            or request["method"] == "CONNECT"
            or request.get("body_metadata", {}).get("truncated")
            or (self.cache_exclude and self.cache_exclude.search(request["uri"]))
        ):
            # A capped request snapshot is only a prefix. It cannot share a
            # cache key with a complete smaller POST containing those bytes.
            return web.json_response({"block": policy == "offline"})
        key = fingerprint(request, self.cache_key_headers)
        hit = (
            await asyncio.to_thread(
                self.cache.get,
                key,
                policy in ("replay", "offline"),
                request["method"],
                open_body=True,
            )
            if self.caching and policy != "record"
            else None
        )
        if hit:
            LOG.info(
                "HIT %s %s %s %s", source, request_id, request["method"], request["uri"]
            )
            return await self.replay(req, hit, request["method"], record_navigation)
        if self.archive_replay and policy != "record":
            # Archive lookup can seek/decompress a WACZ on slow storage. Keep
            # that work outside the cache lock so existing hits remain fast.
            saved = await asyncio.to_thread(self.archive.lookup, request)
            if saved:
                status, fields, payload = saved
                if self.caching:
                    with payload:
                        await asyncio.to_thread(
                            self.cache.put,
                            key,
                            status,
                            fields,
                            payload,
                            request["method"],
                        )
                    hit = await asyncio.to_thread(
                        self.cache.get, key, method=request["method"], open_body=True
                    )
                else:
                    size = os.fstat(payload.fileno()).st_size
                    if complete_response(status, fields, size, request["method"]):
                        # Archive replay owns the same seekable disk stream as a
                        # cache hit, including when persistent caching is disabled.
                        hit = {
                            "stream": payload,
                            "size": size,
                            "status": status,
                            "headers": response_headers(
                                fields, size, request["method"], status
                            ),
                        }
                    else:
                        payload.close()
                if hit:
                    self.stats["archive_hit"] += 1
                    LOG.info(
                        "ARCHIVE %s %s %s %s",
                        source,
                        request_id,
                        request["method"],
                        request["uri"],
                    )
                    return await self.replay(
                        req, hit, request["method"], record_navigation
                    )
        if self.caching and policy == "auto":
            while True:
                pending = self.pending.get(key)
                if pending is None:
                    # Claim after awaited lookups, atomically with insertion.
                    # Listener IDs are independent, so ownership includes source.
                    self.pending[key] = (
                        time.monotonic(),
                        asyncio.get_running_loop().create_future(),
                        (source, request_id),
                    )
                    break
                outcome = await asyncio.shield(pending[1])
                if isinstance(outcome, dict):
                    return web.json_response(outcome)
                hit = await asyncio.to_thread(
                    self.cache.get, key, method=request["method"], open_body=True
                )
                if hit:
                    return await self.replay(
                        req, hit, request["method"], record_navigation
                    )
                if outcome != "cancelled":
                    break
                # A cancelled client did not finish the shared fill. Elect one
                # of its waiting clients to replace it; the others join that
                # fill instead of all opening the same origin connection.
        self.stats["miss"] += 1
        LOG.info(
            "%s %s %s %s %s",
            "BLOCK" if policy == "offline" else "MISS",
            source,
            request_id,
            request["method"],
            request["uri"],
        )
        return web.json_response({"block": policy == "offline"})

    def finish_pending(self, key, owner, outcome=None):
        pending = self.pending.get(key)
        if pending and pending[2] == owner:
            # A late completion from an expired fill cannot release its newer
            # replacement or unrelated traffic on the other listener.
            self.pending.pop(key)
            pending[1].set_result(outcome)

    async def event(self, req):
        with ExitStack() as staging:
            payload = None
            if req.content_type == "multipart/form-data":
                parts = await req.multipart()
                metadata = await parts.next()
                if metadata is None or metadata.name != "event":
                    raise web.HTTPBadRequest(text="Missing event metadata")
                event = await metadata.json()
                part = await parts.next()
                if part is None or part.name != "response":
                    raise web.HTTPBadRequest(text="Missing response body")
                # Bound memory while the engine streams its anonymous capture.
                # Closing this file also cleans up cancelled or failed transfers.
                # Creating/locking the file can wait on storage or publication.
                # Keep that off the network loop, including during eviction.
                opening = asyncio.create_task(
                    asyncio.to_thread(staging.enter_context, self.cache.stage())
                )
                try:
                    payload = await asyncio.shield(opening)
                except asyncio.CancelledError:
                    # A worker keeps running after cancellation. Let it register
                    # cleanup before ExitStack closes, so its file cannot leak.
                    await opening
                    raise
                size = 0
                buffered = bytearray()
                while chunk := await part.read_chunk(128 * 1024):
                    size += len(chunk)
                    if size > self.body_limit:
                        raise web.HTTPRequestEntityTooLarge(
                            max_size=self.body_limit, actual_size=size
                        )
                    # Stream reads may return tiny fragments (8 KiB on macOS
                    # Unix sockets). Batch bounded writes instead of waking a
                    # worker thread for every fragment of a large download.
                    buffered.extend(chunk)
                    if len(buffered) >= 128 * 1024:
                        await asyncio.to_thread(payload.write, buffered)
                        buffered.clear()
                if buffered:
                    await asyncio.to_thread(payload.write, buffered)
                await asyncio.to_thread(payload.flush)
            else:
                event = await asyncio.to_thread(json.loads, await req.read())
            if "hit" in event:
                self.stats["hit"] += int(event["hit"])
            elif "RequestComplete" in event:
                flow = event["RequestComplete"]
                source = (
                    "worker"
                    if req.headers.get("X-ArchiveBox-Proxy-Worker") == "true"
                    else "visitor"
                )
                request, response = flow["request"], flow["response"]
                policy = self.worker_policy if source == "worker" else self.policy
                key = await asyncio.to_thread(
                    fingerprint, request, self.cache_key_headers
                )
                if any(
                    k.lower() == "x-archivebox-proxy-cache" and v in ("HIT", "ERROR")
                    for k, v in headers(response)
                ):
                    # Synthetic replay also emits RequestComplete. Re-storing it
                    # would extend its TTL on every hit instead of expiring it.
                    # Local proxy failures must not replace an origin capture either.
                    # Followers share a failed origin attempt, without
                    # persisting that error or multiplying its TLS handshakes.
                    self.finish_pending(
                        key,
                        (source, flow["id"]),
                        {"block": True, "status": int(response["status"])},
                    )
                    return web.Response(status=204)
                outcome = None
                if any(
                    m.get("body_metadata", {}).get("truncated")
                    for m in (request, response)
                ):
                    self.stats["truncated"] += 1
                    if (
                        response.get("body_metadata", {}).get("truncated")
                        and response.get("body_metadata", {}).get("total_seen", 0)
                        < self.body_limit
                        and not request.get("body_metadata", {}).get("truncated")
                    ):
                        # Only a cancelled client elects a replacement. A broken
                        # origin must not make every waiter refetch its same prefix.
                        outcome = (
                            "cancelled"
                            if flow.get("cancelled")
                            else {
                                "block": True,
                                "status": 502,
                                "error": "Upstream response incomplete",
                            }
                        )
                    LOG.warning(
                        "Capture incomplete or exceeded body limit: %s %s %s %s",
                        source,
                        flow["id"],
                        request["method"],
                        request["uri"],
                    )
                elif (
                    self.caching
                    and policy != "offline"
                    and not (
                        self.cache_exclude and self.cache_exclude.search(request["uri"])
                    )
                ):
                    stored = await asyncio.to_thread(
                        lambda: self.cache.put(
                            key,
                            int(response["status"]),
                            headers(response),
                            payload if payload is not None else body(response),
                            request["method"],
                            staged=payload is not None,
                        )
                    )
                    self.stats["stored" if stored else "uncacheable"] += 1
                    LOG.info(
                        "%s %s %s %s %s %s",
                        "STORED" if stored else "UNCACHED",
                        source,
                        flow["id"],
                        response["status"],
                        request["method"],
                        request["uri"],
                    )
                self.finish_pending(key, (source, flow["id"]), outcome)
            else:
                kind = next(iter(event))
                if kind == "Error":
                    # Native transport errors currently carry no request ID. Release
                    # waiting clients rather than leave them behind a failed fill.
                    for _, future, _ in self.pending.values():
                        future.set_result(None)
                    self.pending.clear()
                self.stats[kind] += 1
                # Keep native protocol events without inventing WARC encodings for
                # DNS, WebSocket messages or raw UDP. Rotation bounds debug storage.
                await self.log_event(self.cache.root / "events.jsonl", event)
            return web.Response(status=204)

    async def replay(self, req, hit, method, record_navigation):
        # Return metadata and the open disk stream in the same lookup response.
        # This removes a second RPC and ticket lifetime without reopening a path
        # that eviction could unlink between lookup and delivery.
        with hit["stream"] as stream:
            fields = [
                (k, v)
                for k, v in hit["headers"]
                if k.lower() != "x-archivebox-proxy-cache"
            ]
            fields.append(("X-ArchiveBox-Proxy-Cache", "HIT"))
            encoded = []
            for name, value in fields:
                try:
                    raw = value.encode("latin1")
                except UnicodeEncodeError:
                    raw = value.encode("utf8")
                encoded.append(
                    {"name": name, "value_base64": base64.b64encode(raw).decode()}
                )
            size = 0 if method == "HEAD" else hit["size"]
            metadata = {"status": hit["status"], "headers": encoded, "size": size}
            # Navigation logging and hooks must execute for every actual visit.
            # Anonymous archive streams have no persistent row to validate.
            if not record_navigation and "cache" in hit:
                metadata["cache"] = hit["cache"]
            metadata = json.dumps(metadata, separators=(",", ":")).encode() + b"\n"
            # Original headers remain opaque metadata: local HTTP serialization
            # must not change duplicate values, obs-text, redirects, or HEAD size.
            response = web.StreamResponse(
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Length": str(len(metadata) + size),
                    "X-ArchiveBox-Proxy-Cache": "HIT",
                }
            )
            self.stats["hit"] += 1
            await response.prepare(req)
            await response.write(metadata)
            if size:
                if req.transport is None:
                    raise ConnectionResetError("Replay client disconnected")
                sent = await asyncio.get_running_loop().sendfile(
                    req.transport, stream, count=size
                )
                if sent != size:
                    raise ConnectionResetError("Cached body was truncated")
            await response.write_eof()
        return response

    async def maintenance(self):
        while True:
            for key, (started, future, _) in list(self.pending.items()):
                if time.monotonic() - started >= 120:
                    self.pending.pop(key)
                    future.set_result(None)
            if self.caching:
                await asyncio.to_thread(self.cache.prune)
            if self.archive_replay:
                await asyncio.to_thread(self.archive.refresh)
            await asyncio.sleep(60)

    async def run_hooks(self):
        from .hooks import HookRunner

        if not self.record:
            await asyncio.Event().wait()
        return await HookRunner(
            self.cache, self.hooks, self.hook_env, self.hook_cwd
        ).run()

    def app(self):
        @web.middleware
        async def auth(request, handler):
            if not secrets.compare_digest(
                request.headers.get("Authorization", "").encode(
                    "utf8", "surrogateescape"
                ),
                f"Bearer {self.token}".encode(),
            ):
                raise web.HTTPUnauthorized()
            return await handler(request)

        app = web.Application(middlewares=[auth], client_max_size=self.event_limit)
        app.router.add_post("/lookup", self.lookup)
        app.router.add_post("/event", self.event)

        async def health(_):
            return web.json_response({"status": "ok", "counters": dict(self.stats)})

        app.router.add_get("/health", health)

        async def close_pending(_):
            for _, future, _ in self.pending.values():
                future.cancel()
            self.pending.clear()

        # aiohttp waits for active handlers before on_cleanup. Wake pending
        # lookups during shutdown, otherwise those handlers keep shutdown alive.
        app.on_shutdown.append(close_pending)
        return app
