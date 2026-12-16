"""Cancel real clients during cache fill, replay lookup, and HTTPS uploads."""

import base64
import http.client
import json
import os
import select
import socket
import sqlite3
import ssl
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread

import pytest
from test_proxy_live import Proxy


def test_cancelled_manifest_reader_leaves_complete_offline_response(tmp_path):
    proxy = Proxy(
        tmp_path / "manifest-prefix",
        "--no-record",
        "--no-replay",
        "--worker-policy",
        "offline",
        "--cache-key-headers",
        "*",
    )
    url = "https://releases.astral.sh/github/versions/main/v1/uv.ndjson"
    env = {
        **os.environ,
        # Node prefers lowercase variables. Override both spellings so the
        # client reaches the test listener, whose upstream is the CI cache.
        "http_proxy": f"http://127.0.0.1:{proxy.port}",
        "https_proxy": f"http://127.0.0.1:{proxy.port}",
        "HTTP_PROXY": f"http://127.0.0.1:{proxy.port}",
        "HTTPS_PROXY": f"http://127.0.0.1:{proxy.port}",
        "NODE_USE_ENV_PROXY": "1",
        "NODE_EXTRA_CA_CERTS": str(proxy.data / "ca/proxelar-ca.pem"),
    }
    script = """
import assert from 'node:assert/strict';
import {writeFile} from 'node:fs/promises';
const response = await fetch(process.argv[1], {
    headers: {'User-Agent': 'archivebox-proxy', 'Accept-Encoding': 'identity'},
    signal: AbortSignal.timeout(10000),
});
assert.equal(response.status, 200);
if (process.argv[2] === 'prefix') {
    const reader = response.body.getReader();
    const {value, done} = await reader.read();
    assert.equal(done, false);
    assert.ok(value.length > 0 && value.length < Number(response.headers.get('content-length')));
    await reader.cancel();
} else {
    assert.equal(response.headers.get('x-archivebox-proxy-cache'), 'HIT');
    await writeFile(process.argv[2], Buffer.from(await response.arrayBuffer()));
}
"""
    try:
        # Reproduce setup-uv's early close against its actual, finite manifest.
        # Finishing the origin transfer must not require another client to read
        # it: the next request is made on the strictly offline listener.
        subprocess.run(
            ["node", "--input-type=module", "-e", script, url, "prefix"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        proxy.wait_stored(url)
        saved = tmp_path / "manifest.ndjson"
        subprocess.run(
            ["node", "--input-type=module", "-e", script, url, str(saved)],
            env={
                **env,
                "http_proxy": f"http://127.0.0.1:{proxy.worker}",
                "https_proxy": f"http://127.0.0.1:{proxy.worker}",
                "HTTP_PROXY": f"http://127.0.0.1:{proxy.worker}",
                "HTTPS_PROXY": f"http://127.0.0.1:{proxy.worker}",
            },
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        # Compare against the same CI cache independently of both local
        # listeners. A direct live manifest may have changed since warmup.
        reference = subprocess.run(
            [
                "curl",
                "--fail",
                "--silent",
                "--show-error",
                "--max-time",
                "15",
                url,
            ],
            capture_output=True,
            timeout=20,
            check=True,
        ).stdout
        assert saved.read_bytes() == reference
        assert all(json.loads(line)["artifacts"] for line in reference.splitlines())
    finally:
        proxy.close()


def test_concurrent_prefix_reads_do_not_serialize_after_repeated_cancellation(tmp_path):
    stopped = Event()

    class Origin(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            # A known-length response can finish filling the cache after a
            # disconnect. This test needs a stream that actually cancels.
            if stopped.wait(0.25):
                return
            self.close_connection = True
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                while not stopped.is_set():
                    self.wfile.write(b"1\r\n*\r\n")
                    self.wfile.flush()
                    stopped.wait(0.005)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *_):
            pass

    class Server(ThreadingHTTPServer):
        request_queue_size = 64

    proxy = Proxy(
        tmp_path / "response-prefix", "--no-record", "--no-replay", direct=True
    )
    address = f"http://127.0.0.1:{proxy.port}"
    try:
        with Server(("127.0.0.1", 0), Origin) as origin:
            thread = Thread(target=origin.serve_forever, kwargs={"poll_interval": 0.05})
            thread.start()
            url = f"http://127.0.0.1:{origin.server_port}/prefix"
            try:
                result = subprocess.run(
                    [
                        "node",
                        "--input-type=module",
                        "-e",
                        """
import assert from 'node:assert/strict';
const results = await Promise.all(Array.from({length: 40}, async () => {
    const response = await fetch(
        process.argv[1],
        {headers: {'User-Agent': 'archivebox-proxy'}, signal: AbortSignal.timeout(5000)},
    );
    assert.equal(response.status, 200);
    assert.equal(response.headers.has('content-length'), false);
    const reader = response.body.getReader();
    try {
        const {done, value} = await reader.read();
        assert.equal(done, false);
        assert.ok(value.length > 0);
        assert.ok(value.every(byte => byte === 42));
        return response.status;
    } finally {
        await reader.cancel();
    }
}));
assert.deepEqual(results, Array(40).fill(200));
console.log('40 response prefix reads completed');
""",
                        url,
                    ],
                    env={
                        **os.environ,
                        "HTTP_PROXY": address,
                        "HTTPS_PROXY": address,
                        "http_proxy": address,
                        "https_proxy": address,
                        "NO_PROXY": "",
                        "no_proxy": "",
                        "NODE_USE_ENV_PROXY": "1",
                        "NODE_EXTRA_CA_CERTS": str(proxy.data / "ca/proxelar-ca.pem"),
                    },
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                assert result.returncode == 0, result.stderr
                assert "40 response prefix reads completed" in result.stdout
            finally:
                stopped.set()
                origin.shutdown()
                thread.join()
    finally:
        proxy.close()

    with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
        assert db.execute("SELECT count(*) FROM responses").fetchone() == (0,)
    log = proxy.log_path.read_text()
    assert (
        sum(
            " MISS visitor " in line and line.endswith(f" GET {url}")
            for line in log.splitlines()
        )
        == 40
    )
    assert log.count("Capture incomplete") >= 2


def test_slow_responses_do_not_block_other_requests_to_the_same_origin(tmp_path):
    proxy = Proxy(tmp_path / "busy-origin", "--no-record", "--no-replay", direct=True)
    downloads = []
    responses = []
    try:
        # These real responses send their headers immediately and continue
        # streaming for ten seconds. Each occupies one upstream HTTP/1 connection.
        for index in range(5):
            connection = http.client.HTTPSConnection(
                "127.0.0.1",
                proxy.port,
                context=ssl.create_default_context(
                    cafile=str(proxy.data / "ca/proxelar-ca.pem")
                ),
                timeout=5,
            )
            connection.set_tunnel("httpbingo.org", 443)
            downloads.append(connection)
            connection.request(
                "GET",
                f"/drip?duration=10&numbytes=1000&delay=0&download={index}",
                headers={"User-Agent": "archivebox-proxy"},
            )
            response = connection.getresponse()
            responses.append(response)
            assert response.status == 200
            assert response.read(1) == b"*"
        started = time.monotonic()
        fields, body = proxy.fetch("https://httpbingo.org/get")
        elapsed = time.monotonic() - started
        assert fields.split()[1] == b"200"
        assert json.loads(body)["url"] == "https://httpbingo.org/get"
        assert elapsed < 5, (
            f"Unrelated request waited {elapsed:.2f}s for streaming downloads"
        )
        # Removing a busy connection from the reuse pool must preserve its
        # in-flight response, including all bytes still arriving from the origin.
        for response in responses:
            assert response.read() == b"*" * 999
    finally:
        for connection in downloads:
            connection.close()
        proxy.close()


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
    proxy = Proxy(
        tmp_path / "before-headers", "--no-record", "--no-replay", direct=True
    )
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
    proxy = Proxy(tmp_path / "leader", "--no-record", "--no-replay", direct=True)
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
        # The finite origin transfer finishes after the leader disconnects.
        # Every waiter must use that complete capture, without a second fetch.
        assert (
            sum(
                "x-archivebox-proxy-cache: hit"
                in (tmp_path / f"follower-{i}.headers").read_text().lower()
                for i in range(8)
            )
            == 8
        )
        proxy.wait_stored(url)
        fields, repeated = proxy.fetch(url)
        assert b"x-archivebox-proxy-cache: HIT" in fields
        assert repeated == content
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            assert db.execute("SELECT status,size FROM responses").fetchall() == [
                (200, 600)
            ]
        log = proxy.log_path.read_text()
        assert "Capture incomplete" not in log
        assert (
            sum("MISS visitor" in line and url in line for line in log.splitlines())
            == 1
        )
    finally:
        for child in children:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=2)
        proxy.close()


def test_cancelled_pending_followers_leave_leader_and_cache_usable(tmp_path):
    proxy = Proxy(tmp_path / "followers", "--no-record", "--no-replay", direct=True)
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
    proxy = Proxy(tmp_path / "shutdown", "--no-record", "--no-replay", direct=True)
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


def test_metadata_failure_fails_lookup_closed_and_recovers_without_restart(tmp_path):
    proxy = Proxy(
        tmp_path / "metadata-failure",
        "--no-record",
        "--no-replay",
        "--worker-policy",
        "offline",
    )
    url = "https://news.ycombinator.com/y18.svg"
    renamed = False
    try:
        _, original = proxy.fetch(url)
        assert original.startswith(b"<svg ") and original.endswith(b"</svg>")
        proxy.wait_stored(url)
        fields, replayed = proxy.fetch(url, worker=True)
        assert b"x-archivebox-proxy-cache: HIT" in fields
        assert replayed == original
        process = proxy.process.pid
        # Break the actual metadata query while retaining every cached row and
        # body. Both listeners must fail closed instead of fetching the origin.
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            db.execute("ALTER TABLE responses RENAME TO unavailable_responses")
        renamed = True
        for listener in (proxy.port, proxy.worker):
            command = curl(proxy, url)
            command[command.index("--proxy") + 1] = f"http://127.0.0.1:{listener}"
            failed = subprocess.run(
                command + ["--http1.1", "--dump-header", "-"],
                capture_output=True,
                check=True,
            )
            assert b"HTTP/1.1 503" in failed.stdout, failed.stdout
            assert b"x-archivebox-proxy-cache: error" in failed.stdout.lower()
            assert failed.stdout.endswith(b"Cache unavailable"), failed.stdout
            assert proxy.process.poll() is None, proxy.log_path.read_text()
        # Leave the real failure in place across the normal maintenance tick.
        # Pruning must report the error without terminating either listener.
        deadline = time.monotonic() + 70
        while "Cache maintenance failed" not in proxy.log_path.read_text():
            assert proxy.process.poll() is None, proxy.log_path.read_text()
            assert time.monotonic() < deadline, proxy.log_path.read_text()
            time.sleep(0.1)
        _, health = proxy.fetch(
            "https://archivebox-proxy.localhost/health", worker=True
        )
        assert json.loads(health) == {"status": "ok"}
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            db.execute("ALTER TABLE unavailable_responses RENAME TO responses")
        renamed = False
        for worker in (False, True):
            fields, replayed = proxy.fetch(url, worker=worker)
            assert b"x-archivebox-proxy-cache: HIT" in fields
            assert replayed == original
        assert proxy.process.pid == process and proxy.process.poll() is None
        assert "Cache lookup failed" in proxy.log_path.read_text()
    finally:
        if renamed:
            with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
                db.execute("ALTER TABLE unavailable_responses RENAME TO responses")
        proxy.close()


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
