"""Cancel real clients during cache fill, replay lookup, and HTTPS uploads."""

import base64
import http.client
import json
import select
import socket
import sqlite3
import ssl
import subprocess
import time
from pathlib import Path

import pytest
from test_proxy_live import Proxy


def curl(proxy, url):
    return [
        "curl",
        "--noproxy",
        "",
        "--silent",
        "--show-error",
        "--no-buffer",
        "--max-time",
        "10",
        "--proxy",
        f"http://127.0.0.1:{proxy.port}",
        "--cacert",
        str(proxy.data / "ca/proxelar-ca.pem"),
        url,
    ]


@pytest.mark.parametrize("method", ["GET", "POST"])
def test_cancelled_http2_leader_before_headers_releases_followers(tmp_path, method):
    proxy = Proxy(tmp_path / "before-headers", "--no-record", "--no-replay")
    url = "https://httpbingo.org/delay/3?cancel-before-headers=1"
    command = curl(proxy, url) + ["--http2", "--request", method]
    if method == "POST":
        command += ["--data", "url=https://news.ycombinator.com/"]
    children = []
    try:
        leader = subprocess.Popen(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        children.append(leader)
        deadline = time.monotonic() + 5
        while not any(
            "MISS visitor" in line and url in line
            for line in proxy.log_path.read_text().splitlines()
        ):
            assert time.monotonic() < deadline, proxy.log_path.read_text()
            time.sleep(0.01)
        cancelled_waiters = [
            subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            for _ in range(2)
        ]
        children.extend(cancelled_waiters)
        time.sleep(0.2)
        for waiter in cancelled_waiters:
            waiter.terminate()
            waiter.communicate(timeout=2)
        # Cancel during the origin's delayed headers, before response-body
        # capture exists. HTTP/2 drops the entire service future at this point.
        # The cancelled waiters may still be awaiting lookup: if one inherits
        # the fill, its failed intercept delivery must immediately release it.
        assert leader.poll() is None
        leader.terminate()
        content, _ = leader.communicate(timeout=2)
        assert content == b""
        followers = [
            subprocess.Popen(
                command + ["--dump-header", str(tmp_path / f"follower-{i}.headers")],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            for i in range(8)
        ]
        children.extend(followers)
        completed = [follower.communicate(timeout=8) for follower in followers]
        assert all(follower.returncode == 0 for follower in followers), completed
        assert all(json.loads(body)["url"] == url for body, _ in completed)
        assert all(body == completed[0][0] for body, _ in completed)
        fields = [(tmp_path / f"follower-{i}.headers").read_text() for i in range(8)]
        assert all("HTTP/2 200" in headers for headers in fields)
        assert sum("x-archivebox-proxy-cache: hit" in h.lower() for h in fields) == 7
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            assert db.execute("SELECT status,size FROM responses").fetchall() == [
                (200, len(completed[0][0]))
            ]
        assert "Capture incomplete" in proxy.log_path.read_text()
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=2)
        proxy.close()


def test_cancelled_cold_leader_releases_follower_without_caching_prefix(tmp_path):
    proxy = Proxy(tmp_path / "leader", "--no-record", "--no-replay")
    url = "https://httpbingo.org/drip?duration=3&numbytes=600&delay=0"
    children = []
    try:
        leader = subprocess.Popen(
            curl(proxy, url), stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        children.append(leader)
        assert select.select([leader.stdout], [], [], 5)[0]
        assert leader.stdout.read(1)
        followers = []
        for i in range(8):
            follower = subprocess.Popen(
                curl(proxy, url)
                + ["--dump-header", str(tmp_path / f"follower-{i}.headers")],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            followers.append(follower)
        children.extend(followers)
        # The live origin takes three seconds. Let clients enter their pending
        # lookups, then drop the leader while its response is still incomplete.
        time.sleep(0.2)
        leader.terminate()
        leader.communicate(timeout=2)
        completed = [follower.communicate(timeout=8) for follower in followers]
        assert all(follower.returncode == 0 for follower in followers), completed
        assert all(len(content) == 600 for content, _ in completed)
        content = completed[0][0]
        # Exactly one waiter may replace the cancelled origin attempt. Letting
        # every waiter forward multiplies traffic precisely when clients fail.
        assert (
            sum(
                "x-archivebox-proxy-cache: hit"
                in (tmp_path / f"follower-{i}.headers").read_text().lower()
                for i in range(8)
            )
            == 7
        )
        proxy.wait_stored(url)
        fields, repeated = proxy.fetch(url)
        assert b"x-archivebox-proxy-cache: HIT" in fields
        assert repeated == content
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            assert db.execute("SELECT status,size FROM responses").fetchall() == [
                (200, 600)
            ]
        assert "Capture incomplete" in proxy.log_path.read_text()
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=2)
        proxy.close()


def test_cancelled_pending_followers_leave_leader_and_cache_usable(tmp_path):
    proxy = Proxy(tmp_path / "followers", "--no-record", "--no-replay")
    url = "https://httpbingo.org/delay/3?cancelled-followers=1"
    children = []
    try:
        leader = subprocess.Popen(
            curl(proxy, url), stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        children.append(leader)
        deadline = time.monotonic() + 5
        while not any(
            "MISS visitor" in line and url in line
            for line in proxy.log_path.read_text().splitlines()
        ):
            assert time.monotonic() < deadline, proxy.log_path.read_text()
            time.sleep(0.01)
        followers = [
            subprocess.Popen(
                curl(proxy, url), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            for _ in range(32)
        ]
        children.extend(followers)
        time.sleep(0.2)
        for child in followers:
            child.terminate()
        for child in followers:
            child.wait(timeout=2)
        content, error = leader.communicate(timeout=8)
        assert leader.returncode == 0, error.decode()
        assert json.loads(content)["url"] == url
        proxy.wait_stored(url)
        fields, repeated = proxy.fetch(url)
        assert b"x-archivebox-proxy-cache: HIT" in fields
        assert repeated == content
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            assert db.execute("SELECT count(*) FROM responses").fetchone() == (1,)
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=2)
        proxy.close()


def test_disconnected_https_upload_never_becomes_a_cached_complete_post(tmp_path):
    proxy = Proxy(tmp_path / "upload", "--no-record", "--no-replay")
    fixture = Path(__file__).parent / "fixtures/archivewebpage/archivewebpage.wacz"
    url = "https://httpbingo.org/post?cancelled-upload=1"
    try:
        connection = http.client.HTTPSConnection(
            "127.0.0.1",
            proxy.port,
            context=ssl.create_default_context(
                cafile=str(proxy.data / "ca/proxelar-ca.pem")
            ),
            timeout=5,
        )
        connection.set_tunnel("httpbingo.org", 443)
        try:
            connection.connect()
            connection.putrequest("POST", "/post?cancelled-upload=1")
            connection.putheader("Content-Type", "application/octet-stream")
            connection.putheader("Content-Length", str(fixture.stat().st_size))
            connection.endheaders()
            with fixture.open("rb") as stream:
                connection.send(stream.read(4096))
            # Closing this real TLS connection guarantees a body shorter than
            # its declared length, rather than a curl timeout during connection.
        finally:
            connection.close()
        contents = []
        for name in ("complete", "repeated"):
            target, fields = tmp_path / name, tmp_path / (name + ".headers")
            subprocess.run(
                curl(proxy, url)
                + [
                    "--fail",
                    "-H",
                    "Content-Type: application/octet-stream",
                    "--data-binary",
                    "@" + str(fixture),
                    "--dump-header",
                    str(fields),
                    "--output",
                    str(target),
                ],
                check=True,
            )
            contents.append(target.read_bytes())
            if name == "complete":
                assert "x-archivebox-proxy-cache: hit" not in fields.read_text().lower()
                proxy.wait_stored(url, method="POST")
            else:
                assert "x-archivebox-proxy-cache: hit" in fields.read_text().lower()
        assert contents[0] == contents[1]
        echoed = json.loads(contents[0])["data"]
        assert echoed.startswith("data:application/octet-stream;base64,")
        assert (
            base64.urlsafe_b64decode(echoed.partition(",")[2]) == fixture.read_bytes()
        )
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            assert db.execute("SELECT count(*) FROM responses").fetchone() == (1,)
        assert proxy.process.poll() is None
    finally:
        proxy.close()


def test_body_limit_does_not_truncate_clients_or_trap_uncacheable_waiters(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    proxy = Proxy(
        tmp_path / "limited", "--no-record", "--no-replay", "--body-limit", "64"
    )
    try:
        url = "https://httpbingo.org/bytes/4096"
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(
                pool.map(
                    lambda _: subprocess.run(
                        curl(proxy, url), capture_output=True, check=False
                    ),
                    range(8),
                )
            )
        assert all(
            result.returncode == 0 and len(result.stdout) == 4096 for result in results
        ), results
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            assert db.execute("SELECT count(*) FROM responses").fetchone() == (0,)

        fixture = Path(__file__).parent / "fixtures/archivewebpage/archivewebpage.wacz"
        upload = subprocess.run(
            curl(proxy, "https://httpbingo.org/post")
            + [
                "--fail",
                "-H",
                "Content-Type: application/octet-stream",
                "--data-binary",
                "@" + str(fixture),
            ],
            capture_output=True,
            check=True,
        )
        echoed = json.loads(upload.stdout)["data"]
        assert echoed.startswith("data:application/octet-stream;base64,")
        assert (
            base64.urlsafe_b64decode(echoed.partition(",")[2]) == fixture.read_bytes()
        )
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            assert db.execute("SELECT count(*) FROM responses").fetchone() == (0,)

        small = "https://httpbingo.org/bytes/16"
        _, original = proxy.fetch(small)
        assert len(original) == 16
        proxy.wait_stored(small)
        fields, repeated = proxy.fetch(small)
        assert b"x-archivebox-proxy-cache: HIT" in fields
        assert repeated == original
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            assert db.execute("SELECT status,size FROM responses").fetchall() == [
                (200, 16)
            ]
    finally:
        proxy.close()


def test_incomplete_upload_is_rejected_before_forwarding_upstream(tmp_path):
    proxy = Proxy(tmp_path / "half-close", "--no-record", "--no-replay")
    fixture = Path(__file__).parent / "fixtures/archivewebpage/archivewebpage.wacz"
    connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
    try:
        connection.putrequest("POST", "http://httpbingo.org/post?incomplete-upload=1")
        connection.putheader("Content-Type", "application/octet-stream")
        connection.putheader("Content-Length", str(fixture.stat().st_size))
        connection.endheaders()
        with fixture.open("rb") as stream:
            connection.send(stream.read(4096))
        # A half-close preserves the response direction, so the real client can
        # inspect rejection of its incomplete body. Forwarding this broken body
        # queues dead clients behind origin requests and retains their sockets.
        connection.sock.shutdown(socket.SHUT_WR)
        response = connection.getresponse()
        assert response.status == 400
        assert response.read() == b"Incomplete request body"
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            assert db.execute("SELECT count(*) FROM responses").fetchone() == (0,)
    finally:
        connection.close()
        proxy.close()


def test_truncated_origin_is_not_retried_by_every_waiting_client(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    proxy = Proxy(tmp_path / "origin-truncated", "--no-record", "--no-replay")
    # This real origin endpoint sends 104 bytes while declaring 1000. Use HTTP/1
    # over plain HTTP: its HTTP/2 endpoint resets before sending response headers.
    url = "http://httpbingo.org/response-headers?Content-Length=1000"
    try:

        def fetch(index):
            return subprocess.run(
                curl(proxy, url)
                + [
                    "--max-time",
                    "5",
                    "--output",
                    str(tmp_path / f"body-{index}"),
                    "--write-out",
                    "%{http_code}",
                ],
                capture_output=True,
                text=True,
                check=False,
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(fetch, range(8)))
        assert (
            sum(
                result.returncode == 18 and result.stdout == "200" for result in results
            )
            == 1
        ), results
        assert (
            sum(result.returncode == 0 and result.stdout == "502" for result in results)
            == 7
        ), results
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            assert db.execute("SELECT count(*) FROM responses").fetchone() == (0,)
        assert (
            sum(
                "MISS visitor" in line and url in line
                for line in proxy.log_path.read_text().splitlines()
            )
            == 1
        )
    finally:
        proxy.close()


def test_shutdown_releases_pending_cache_lookups(tmp_path):
    proxy = Proxy(tmp_path / "shutdown", "--no-record", "--no-replay")
    url = "https://httpbingo.org/delay/10?shutdown=1"
    children = []
    try:
        children = [
            subprocess.Popen(
                curl(proxy, url), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            for _ in range(8)
        ]
        deadline = time.monotonic() + 5
        while not any(
            "MISS visitor" in line and url in line
            for line in proxy.log_path.read_text().splitlines()
        ):
            assert time.monotonic() < deadline, proxy.log_path.read_text()
            time.sleep(0.01)
        # Stop while the real origin is delayed and the followers await their
        # shared fill. Controller shutdown must wake those handlers before it
        # waits for active HTTP requests to finish.
        time.sleep(0.2)
        proxy.close()
        assert proxy.process.returncode == 0
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=2)
        if proxy.process.poll() is None:
            proxy.close()


def test_controller_restart_fails_lookup_closed_without_stopping_engine(tmp_path):
    import asyncio
    import os
    import signal
    import tempfile

    from aiohttp import web
    from test_proxy_live import port

    from archivebox_proxy.cli import default_engine
    from archivebox_proxy.server import Controller

    async def scenario(socket_path):
        data = tmp_path / "controller-restart"
        data.mkdir()
        listener = port()
        token = "controller-restart-test"
        controller = None
        runner = None
        engine = None

        async def start_controller():
            nonlocal controller, runner
            controller = Controller(data, token, record=False, replay=False)
            controller.base = "http://localhost"
            runner = web.AppRunner(controller.app(), access_log=None)
            await runner.setup()
            await web.UnixSite(runner, str(socket_path)).start()

        async def stop_controller():
            nonlocal runner, controller
            await runner.cleanup()
            runner = None
            controller.cache.close()
            controller.archive.db.close()
            controller = None

        async def fetch(url):
            client = await asyncio.create_subprocess_exec(
                "curl",
                "--noproxy",
                "",
                "--silent",
                "--show-error",
                "--max-time",
                "10",
                "--proxy",
                f"http://127.0.0.1:{listener}",
                "--cacert",
                str(data / "ca/proxelar-ca.pem"),
                "--dump-header",
                "-",
                url,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            response, error = await client.communicate()
            assert client.returncode == 0, error
            return response

        log_path = tmp_path / "controller-restart-engine.log"
        with log_path.open("wb") as log:
            try:
                await start_controller()
                # The CLI normally owns both process lifetimes. Run its actual
                # native executable against the real Controller app separately
                # so controller shutdown cannot also terminate the engine.
                engine = await asyncio.create_subprocess_exec(
                    default_engine(),
                    "--backend",
                    "http://localhost",
                    "--backend-socket",
                    str(socket_path),
                    "--ca-dir",
                    str(data / "ca"),
                    "--data",
                    str(data),
                    "--bind",
                    f"127.0.0.1:{listener}",
                    env={
                        **os.environ,
                        "ARCHIVEBOX_PROXY_BACKEND_TOKEN": token,
                        "RUST_LOG": "warn",
                    },
                    stdout=log,
                    stderr=log,
                )
                deadline = time.monotonic() + 5
                while True:
                    assert engine.returncode is None, log_path.read_text()
                    try:
                        _, writer = await asyncio.open_connection("127.0.0.1", listener)
                    except OSError:
                        assert time.monotonic() < deadline, log_path.read_text()
                        await asyncio.sleep(0.01)
                    else:
                        writer.close()
                        await writer.wait_closed()
                        break
                health = "http://archivebox-proxy.localhost/health"
                assert (await fetch(health)).endswith(b'{"status":"ok"}\n')
                await stop_controller()
                failed = await fetch(health)
                assert failed.startswith(b"HTTP/1.1 503"), failed
                assert failed.endswith(b"Controller unavailable"), failed
                assert engine.returncode is None, log_path.read_text()
                await start_controller()
                assert (await fetch(health)).endswith(b'{"status":"ok"}\n')
                response = await fetch("https://news.ycombinator.com/y18.svg")
                assert b"<svg " in response and response.endswith(b"</svg>"), response
                assert engine.returncode is None, log_path.read_text()
                assert "Controller lookup failed" in log_path.read_text()
            finally:
                if engine is not None and engine.returncode is None:
                    engine.send_signal(signal.SIGINT)
                    await asyncio.wait_for(engine.wait(), 5)
                if runner is not None:
                    await stop_controller()

    # macOS limits Unix-domain socket paths to 104 bytes; pytest directories
    # can exceed this. Match the CLI's existing short private socket directory.
    with tempfile.TemporaryDirectory(prefix="abx-rpc-", dir="/tmp") as temporary:
        asyncio.run(scenario(Path(temporary) / "controller.sock"))


def test_concurrent_response_spools_flush_before_replay(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    proxy = Proxy(tmp_path / "flush", "--no-record", "--no-replay")
    sizes = (65535, 65536, 65537, 100000)
    urls = [f"https://httpbingo.org/bytes/{size}?seed=42" for size in sizes]
    try:

        def fetch(url):
            return subprocess.run(curl(proxy, url), capture_output=True, check=False)

        # Concurrent real responses exercise partial and exact buffer endings.
        # Compare the later cache HIT byte-for-byte, not just its advertised
        # length: a completion emitted before the final flush loses tail bytes.
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(fetch, urls))
        for url, size, result in zip(urls, sizes, results):
            assert result.returncode == 0, result.stderr
            assert len(result.stdout) == size
            proxy.wait_stored(url)
        for url, result in zip(urls, results):
            fields, replayed = proxy.fetch(url)
            assert b"x-archivebox-proxy-cache: HIT" in fields
            assert replayed == result.stdout
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            assert [
                row[0] for row in db.execute("SELECT size FROM responses ORDER BY size")
            ] == list(sizes)
    finally:
        proxy.close()
