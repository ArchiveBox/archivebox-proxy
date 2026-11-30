"""Local controller for Proxelar's interception events and replay responses."""

import asyncio
import base64
import io
import json
import logging
import secrets
import time
from collections import Counter

from aiohttp import web
from multidict import CIMultiDict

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
        max_bytes=50 * 1024**3,
        cache_ttl=86400,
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
        self.cache = Cache(directory, max_bytes, cache_ttl)
        self.cache_key_headers, self.cache_exclude = (
            cache_key_headers,
            cache_exclude,
        )
        self.pending = {}
        self.archive = Archive(archive, self.cache.root / "archive-index.sqlite3")
        self.token, self.policy = token, policy
        self.record, self.caching, self.archive_replay = record, caching, replay
        # Complete events carry both request and response as base64. Keep the
        # authenticated local envelope large enough for configured capture limits.
        self.event_limit = max(512 * 1024**2, body_limit * 3 + 1024**2)
        self.hooks, self.hook_env, self.hook_cwd = hooks, hook_env, hook_cwd
        self.log_lock = asyncio.Lock()
        self.replays = {}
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
        envelope = await asyncio.to_thread(json.loads, await req.read())
        request = envelope["request"]
        source = "worker" if envelope.get("worker") else "visitor"
        request_id = envelope.get("id", "-")
        hs = {k.lower(): v for k, v in headers(request)}
        if (
            self.record
            and not envelope.get("worker")
            and hs.get("sec-fetch-mode") == "navigate"
            and hs.get("sec-fetch-dest") == "document"
        ):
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
            return web.json_response({"block": self.policy == "offline"})
        key = await asyncio.to_thread(fingerprint, request, self.cache_key_headers)
        hit = (
            await asyncio.to_thread(
                self.cache.get,
                key,
                self.policy in ("replay", "offline"),
                request["method"],
                open_body=True,
            )
            if self.caching and self.policy != "record"
            else None
        )
        if hit:
            LOG.info(
                "HIT %s %s %s %s", source, request_id, request["method"], request["uri"]
            )
            return self.replay_ticket(hit, request["method"])
        if self.archive_replay and self.policy != "record":
            # Archive lookup can seek/decompress a WACZ on slow storage. Keep
            # that work outside the cache lock so existing hits remain fast.
            saved = await asyncio.to_thread(self.archive.lookup, request)
            if saved:
                status, fields, payload = saved
                if self.caching:
                    await asyncio.to_thread(
                        self.cache.put, key, status, fields, payload, request["method"]
                    )
                    hit = await asyncio.to_thread(
                        self.cache.get, key, method=request["method"], open_body=True
                    )
                elif complete_response(status, fields, len(payload), request["method"]):
                    # Replay remains useful with native caching disabled. This
                    # one response owns a transient stream; no cache row or blob.
                    hit = {
                        "stream": io.BytesIO(payload),
                        "status": status,
                        "headers": response_headers(
                            fields, len(payload), request["method"], status
                        ),
                    }
                if hit:
                    self.stats["archive_hit"] += 1
                    LOG.info(
                        "ARCHIVE %s %s %s %s",
                        source,
                        request_id,
                        request["method"],
                        request["uri"],
                    )
                    return self.replay_ticket(hit, request["method"])
        if self.caching and self.policy == "auto":
            pending = self.pending.get(key)
            if pending:
                # Claim after the awaited lookups, without yielding between the
                # check and insertion. Otherwise simultaneous misses all forward.
                # Cancelling a follower must not cancel the origin's cache fill.
                await asyncio.shield(pending[1])
                hit = await asyncio.to_thread(
                    self.cache.get, key, method=request["method"], open_body=True
                )
                if hit:
                    return self.replay_ticket(hit, request["method"])
            else:
                self.pending[key] = (
                    time.monotonic(),
                    asyncio.get_running_loop().create_future(),
                )
        self.stats["miss"] += 1
        LOG.info(
            "%s %s %s %s %s",
            "BLOCK" if self.policy == "offline" else "MISS",
            source,
            request_id,
            request["method"],
            request["uri"],
        )
        return web.json_response({"block": self.policy == "offline"})

    def replay_ticket(self, hit, method):
        # Cache.get opens under eviction protection; archive-only replay owns
        # a transient stream. Both remain valid until this response is delivered.
        stream = hit["stream"]
        ticket = secrets.token_urlsafe(32)
        self.replays[ticket] = (time.monotonic() + 60, hit, method, stream)
        self.stats["hit"] += 1
        # Send opaque header values as metadata, not through the local HTTP
        # server's UTF-8 header serializer. Preserve duplicates and original bytes.
        fields = [
            (k, v) for k, v in hit["headers"] if k.lower() != "x-archivebox-proxy-cache"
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
        return web.json_response(
            {
                "replay": f"{self.base}/replay/{ticket}",
                "status": hit["status"],
                "headers": encoded,
            }
        )

    async def event(self, req):
        event = await asyncio.to_thread(json.loads, await req.read())
        if "RequestComplete" in event:
            flow = event["RequestComplete"]
            source = (
                "worker"
                if req.headers.get("X-ArchiveBox-Proxy-Worker") == "true"
                else "visitor"
            )
            request, response = flow["request"], flow["response"]
            key = await asyncio.to_thread(fingerprint, request, self.cache_key_headers)
            if any(
                k.lower() == "x-archivebox-proxy-cache" and v in ("HIT", "ERROR")
                for k, v in headers(response)
            ):
                # Synthetic replay also emits RequestComplete. Re-storing it
                # would extend its TTL on every hit instead of expiring it.
                # Local proxy failures must not replace an origin capture either.
                pending = self.pending.pop(key, None)
                if pending:
                    pending[1].set_result(None)
                return web.Response(status=204)
            if any(
                m.get("body_metadata", {}).get("truncated") for m in (request, response)
            ):
                self.stats["truncated"] += 1
                LOG.warning(
                    "Capture incomplete or exceeded body limit: %s %s %s %s",
                    source,
                    flow["id"],
                    request["method"],
                    request["uri"],
                )
            elif (
                self.caching
                and self.policy != "offline"
                and not (
                    self.cache_exclude and self.cache_exclude.search(request["uri"])
                )
            ):
                stored = await asyncio.to_thread(
                    lambda: self.cache.put(
                        key,
                        int(response["status"]),
                        headers(response),
                        body(response),
                        request["method"],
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
            pending = self.pending.pop(key, None)
            if pending:
                pending[1].set_result(None)
        else:
            kind = next(iter(event))
            if kind == "Error":
                # Native transport errors currently carry no request ID. Release
                # waiting clients rather than leave them behind a failed fill.
                for _, future in self.pending.values():
                    future.set_result(None)
                self.pending.clear()
            self.stats[kind] += 1
            # Keep native protocol events without inventing WARC encodings for
            # DNS, WebSocket messages or raw UDP. Rotation bounds debug storage.
            await self.log_event(self.cache.root / "events.jsonl", event)
        return web.Response(status=204)

    async def replay(self, req):
        item = self.replays.pop(req.match_info["ticket"], None)
        if not item:
            raise web.HTTPNotFound()
        expires, hit, method, stream = item
        with stream as f:
            if expires < time.monotonic():
                raise web.HTTPNotFound()
            fields = CIMultiDict(hit["headers"])
            fields["X-ArchiveBox-Proxy-Cache"] = "HIT"
            response = web.StreamResponse(status=hit["status"], headers=fields)
            await response.prepare(req)
            if method != "HEAD":
                if "path" in hit:
                    # The controller-to-engine connection is local HTTP. Send
                    # the already-open immutable file directly, avoiding a thread
                    # wakeup and two Python copies for every 128 KiB. Holding this
                    # descriptor also preserves replay across concurrent eviction.
                    if hit["size"]:
                        if req.transport is None:
                            raise ConnectionResetError("Replay client disconnected")
                        sent = await asyncio.get_running_loop().sendfile(
                            req.transport, f, count=hit["size"]
                        )
                        if sent != hit["size"]:
                            raise ConnectionResetError("Cached body was truncated")
                else:
                    while chunk := await asyncio.to_thread(f.read, 128 * 1024):
                        await response.write(chunk)
            await response.write_eof()
        return response

    async def maintenance(self):
        while True:
            for key, (started, future) in list(self.pending.items()):
                if time.monotonic() - started >= 120:
                    self.pending.pop(key)
                    future.set_result(None)
            if self.caching:
                await asyncio.to_thread(self.cache.prune)
            if self.archive_replay:
                await asyncio.to_thread(self.archive.refresh)
            for ticket, item in list(self.replays.items()):
                if item[0] <= time.monotonic():
                    self.replays.pop(ticket)[3].close()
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
            if not request.path.startswith("/replay/") and not secrets.compare_digest(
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
        app.router.add_get("/replay/{ticket}", self.replay)

        async def health(_):
            return web.json_response({"status": "ok", "counters": dict(self.stats)})

        app.router.add_get("/health", health)

        async def close_replays(_):
            for _, future in self.pending.values():
                future.cancel()
            self.pending.clear()
            for item in self.replays.values():
                item[3].close()
            self.replays.clear()

        app.on_cleanup.append(close_replays)
        return app
