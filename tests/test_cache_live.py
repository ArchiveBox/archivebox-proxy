"""Check cache lifetime and bodyless replay against real HTTP responses."""

import json
import sqlite3
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest
from test_proxy_live import Proxy


def test_cache_respect_headers_filter_refreshes_old_metadata_only(tmp_path):
    versions = {"/simple/abxpkg/": "old-index", "/packages/wheel": "old-wheel"}

    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            body = versions[self.path].encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "public, max-age=600")
            self.send_header("Age", "660" if body.startswith(b"old") else "0")
            self.end_headers()
            self.wfile.write(body)

    with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            origin = f"http://127.0.0.1:{server.server_port}"
            index = origin + "/simple/abxpkg/"
            wheel = origin + "/packages/wheel"
            hit = b"x-archivebox-proxy-cache: HIT"
            data = tmp_path / "cache"
            args = ("--no-record", "--no-replay", "--cache-ttl", "259200")
            proxy = Proxy(data, *args, direct=True)
            try:
                for url, body in ((index, b"old-index"), (wheel, b"old-wheel")):
                    assert proxy.fetch(url)[1] == body
                    proxy.wait_stored(url)
                    assert hit in proxy.fetch(url)[0]
            finally:
                proxy.close()

            versions.update(
                {"/simple/abxpkg/": "new-index", "/packages/wheel": "new-wheel"}
            )
            rules = tmp_path / "rules.json"
            rules.write_text(
                json.dumps(
                    {
                        "cache_respect_headers_filter": f"url_prefix:{origin}/simple/",
                    }
                )
            )
            proxy = Proxy(data, *args, "--rules", str(rules), direct=True)
            try:
                fields, body = proxy.fetch(index)
                assert body == b"new-index" and hit not in fields
                proxy.wait_stored(index)
                fields, body = proxy.fetch(index)
                assert body == b"new-index" and hit in fields
                fields, body = proxy.fetch(wheel)
                assert body == b"old-wheel" and hit in fields
            finally:
                proxy.close()
        finally:
            server.shutdown()
            worker.join()


def test_shared_cache_keeps_request_headers_and_coalesces_cold_posts(tmp_path):
    proxy = Proxy(
        tmp_path / "shared", "--cache-key-headers", "*", "--no-record", "--no-replay"
    )
    # More than the native dispatch bound exposes followers blocking the
    # RequestComplete event that must commit their leader's response. httpbingo
    # reads POST bodies after delaying, when its read deadline can have expired:
    # even direct TLS with the body delivered 10ms after headers returns 400. httpbin
    # preserves the same two-second delay while accepting normal body timing.
    url = "https://httpbin.org/delay/2"
    try:

        def fetch(_):
            return proxy.fetch(
                url,
                payload="body=one",
                headers={"Cookie": "session=first", "Authorization": "Bearer first"},
            )

        with ThreadPoolExecutor(max_workers=160) as pool:
            responses = list(pool.map(fetch, range(160)))
        assert (
            sum(b"x-archivebox-proxy-cache: HIT" in fields for fields, _ in responses)
            == 159
        )
        assert len({payload for _, payload in responses}) == 1
        observed = json.loads(responses[0][1])
        assert observed["form"] == {"body": "one"}
        assert observed["headers"]["Cookie"] == "session=first"
        assert observed["headers"]["Authorization"] == "Bearer first"
        # Keep duplicate-field and identity checks on the normal echo endpoint.
        url = "https://httpbingo.org/post"
        fetch(None)
        proxy.wait_stored(url, method="POST")
        for header in ("Cookie", "Authorization"):
            changed = {"Cookie": "session=first", "Authorization": "Bearer first"}
            changed[header] = (
                "session=second" if header == "Cookie" else "Bearer second"
            )
            fields, payload = proxy.fetch(url, payload="body=one", headers=changed)
            assert b"x-archivebox-proxy-cache: HIT" not in fields
            assert json.loads(payload)["headers"][header] == [changed[header]]
            proxy.wait_stored(url, method="POST")
            fields, replayed = proxy.fetch(url, payload="body=one", headers=changed)
            assert b"x-archivebox-proxy-cache: HIT" in fields
            assert replayed == payload
        for values in (["first", "second"], ["second", "first"]):
            fields, payload = proxy.fetch(
                url, payload="body=order", headers={"X-Variant": values}
            )
            assert b"x-archivebox-proxy-cache: HIT" not in fields
            assert json.loads(payload)["headers"]["X-Variant"] == values
            proxy.wait_stored(url, method="POST")
        assert not (proxy.data / "navigations.jsonl").exists()
    finally:
        proxy.close()


def test_cache_filter_selects_which_statuses_to_store_and_reuse(tmp_path):
    data = tmp_path / "filter"
    args = (
        "--worker-policy",
        "offline",
        "--cache-key-headers",
        "*",
        "--no-record",
        "--no-replay",
    )
    old_url = "https://httpbingo.org/status/403?channel=packages"
    proxy = Proxy(data, *args)

    def fetch(url, *, worker=False):
        # curl's exit code verifies the transfer even for an intentional 403.
        # Inspect the HTTP status and the proxy's HIT header independently.
        result = subprocess.run(
            [
                "curl",
                "--silent",
                "--show-error",
                "--noproxy",
                "",
                "--max-time",
                "30",
                "--proxy",
                f"http://127.0.0.1:{proxy.worker if worker else proxy.port}",
                "--cacert",
                str(data / "ca/proxelar-ca.pem"),
                "-o",
                "/dev/null",
                "-w",
                "%{http_code}:%header{x-archivebox-proxy-cache}",
                url,
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        return result.stdout

    try:
        assert fetch(old_url) == "403:"
        proxy.wait_stored(old_url)
        assert fetch(old_url, worker=True) == "403:HIT"
    finally:
        proxy.close()

    rules = tmp_path / "rules.json"
    rules.write_text(
        json.dumps(
            {
                "rules": [
                    {
                        "action": "set_request_header",
                        "url_prefix": "https://httpbingo.org/headers",
                        "name": "X-Proxelar-Rule",
                        "value": "from-file",
                    }
                ],
                "cache_filter": "!url:channel=packages | status:2xx | status:3xx",
            }
        )
    )
    proxy = Proxy(data, *args, "--rules", str(rules))
    try:
        # Apply a changed rule to existing rows as well as future downloads.
        assert fetch(old_url, worker=True) == "504:ERROR"
        assert fetch(old_url) == "403:"
        fresh_url = old_url + "&new=1"
        assert fetch(fresh_url) == "403:"
        for status, query in [
            (200, "packages"),
            (302, "packages"),
            (403, "permissions"),
        ]:
            url = f"https://httpbingo.org/status/{status}?channel={query}"
            assert fetch(url) == f"{status}:"
            proxy.wait_stored(url)
            assert fetch(url, worker=True) == f"{status}:HIT"
        assert fetch(fresh_url, worker=True) == "504:ERROR"
        # A filtered response still went upstream. Its status must be visible
        # even though there is no corresponding row in the cache.
        assert any(
            " INFO UNCACHED visitor " in line and line.endswith(f" 403 GET {fresh_url}")
            for line in proxy.log_path.read_text().splitlines()
        )
        with sqlite3.connect(data / "cache.sqlite3") as db:
            # Old disallowed rows remain on disk; newly excluded responses never enter it.
            assert db.execute(
                "SELECT status FROM responses ORDER BY status"
            ).fetchall() == [
                (200,),
                (302,),
                (403,),
                (403,),
            ]
        # Verify the upstream routing rule and the same cache identity on both listeners.
        url = "https://httpbingo.org/headers"
        _, payload = proxy.fetch(url)
        assert json.loads(payload)["headers"]["X-Proxelar-Rule"] == ["from-file"]
        proxy.wait_stored(url)
        headers, replay = proxy.fetch(url, worker=True)
        assert b"x-archivebox-proxy-cache: HIT" in headers
        assert replay == payload
    finally:
        proxy.close()


def test_cache_exclusion_and_configurable_retention(tmp_path):
    proxy = Proxy(
        tmp_path / "cache",
        "--cache-ttl",
        "259200",
        "--cache-exclude",
        r"^https://pypi\.org/simple/",
    )
    try:
        url = "https://pypi.org/simple/atomicwrites/"
        for _ in range(2):
            fields, payload = proxy.fetch(
                url, headers={"Accept": "application/vnd.pypi.simple.v1+json"}
            )
            assert b"x-archivebox-proxy-cache: HIT" not in fields
            assert json.loads(payload)["name"] == "atomicwrites"
        url = "https://news.ycombinator.com/y18.svg"
        proxy.fetch(url)
        proxy.wait_stored(url)
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            rows = db.execute("SELECT expires-used FROM responses").fetchall()
        assert len(rows) == 1
        assert rows[0][0] >= 259199
    finally:
        proxy.close()


def test_failed_origin_releases_concurrent_cache_waiters(tmp_path):
    # Use a separate reverse proxy with its own untrusted certificate. All
    # clients must get a TLS failure from the origin before curl's deadline,
    # even when the public expired.badssl.com endpoint is unreachable.
    with (
        closing(
            Proxy(
                tmp_path / "origin",
                "--reverse",
                "--target",
                "https://archivebox.io",
                direct=True,
            )
        ) as origin,
        closing(
            Proxy(tmp_path / "failure", "--no-record", "--no-replay", direct=True)
        ) as proxy,
    ):

        def fetch(_):
            return subprocess.run(
                [
                    "curl",
                    "--noproxy",
                    "",
                    "--silent",
                    "--show-error",
                    "--max-time",
                    "10",
                    "--proxy",
                    f"http://127.0.0.1:{proxy.port}",
                    "--cacert",
                    str(proxy.data / "ca/proxelar-ca.pem"),
                    "--output",
                    "/dev/null",
                    "--write-out",
                    "%{http_code}",
                    f"https://127.0.0.1:{origin.port}/",
                ],
                capture_output=True,
                text=True,
                check=False,
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(fetch, range(8)))
        assert all(
            result.returncode == 0 and result.stdout == "502" for result in results
        ), results
        assert "invalid peer certificate" in proxy.log_path.read_text()
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            assert db.execute("SELECT count(*) FROM responses").fetchone()[0] == 0


@pytest.mark.parametrize(
    "url,finishes",
    [
        ("https://httpbingo.org/drip?duration=3&numbytes=300&delay=0", True),
        ("https://httpbingo.org/sse?count=10&duration=3&delay=0", False),
    ],
)
def test_cancelled_response_finishes_only_known_length(tmp_path, url, finishes):
    proxy = Proxy(tmp_path / "cancel", direct=True)
    try:
        # Both origins really stream for three seconds. SSE has no declared
        # length, so it must remain cancellable. The finite response can finish
        # into its bounded disk capture after the client stops reading.
        result = subprocess.run(
            [
                "curl",
                "--silent",
                "--show-error",
                "--noproxy",
                "",
                "--max-time",
                "1",
                "--proxy",
                f"http://127.0.0.1:{proxy.port}",
                "--cacert",
                str(proxy.data / "ca/proxelar-ca.pem"),
                url,
            ],
            capture_output=True,
            check=False,
        )
        assert result.returncode == 28, result.stderr.decode()
        assert result.stdout
        log = tmp_path / "cancel.log"
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if any(
                value in log.read_text()
                for value in ("STORED ", "UNCACHED ", "Capture incomplete")
            ):
                break
            time.sleep(0.05)
        else:
            raise AssertionError(log.read_text())
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            assert db.execute("SELECT status,size FROM responses").fetchall() == (
                [(200, 300)] if finishes else []
            )
        fields, complete = proxy.fetch(url)
        if finishes:
            assert b"x-archivebox-proxy-cache: HIT" in fields
            assert complete == b"*" * 300
        else:
            assert b"x-archivebox-proxy-cache:" not in fields
        assert len(complete) > len(result.stdout)
        if not finishes:
            proxy.wait_stored(url)
        fields, replayed = proxy.fetch(url, worker=True)
        assert b"x-archivebox-proxy-cache: HIT" in fields
        assert replayed == complete
    finally:
        proxy.close()


def test_duplicate_cache_control_retains_longer_origin_lifetime(tmp_path):
    proxy = Proxy(tmp_path / "cache")
    try:
        # Real HN assets send max-age and public as separate fields. This live
        # response has the same shape without Expires masking a dropped max-age.
        url = (
            "https://httpbingo.org/response-headers?"
            "Cache-Control=max-age%3D172800&Cache-Control=public"
        )
        fields, _ = proxy.fetch(url)
        assert b"cache-control: max-age=172800" in fields.split(b"\r\n")
        assert b"cache-control: public" in fields.split(b"\r\n")
        proxy.wait_stored(url)
        repeated, _ = proxy.fetch(url, worker=True)
        assert b"x-archivebox-proxy-cache: HIT" in repeated
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            lifetime = db.execute("SELECT expires-used FROM responses").fetchone()[0]
        assert lifetime > 172790
    finally:
        proxy.close()


def test_cached_204_has_no_body_or_content_length(tmp_path):
    proxy = Proxy(tmp_path / "cache")
    try:
        _, original = proxy.fetch("https://httpbingo.org/status/204")
        proxy.wait_stored("https://httpbingo.org/status/204")
        fields, replayed = proxy.fetch("https://httpbingo.org/status/204", worker=True)
        assert original == replayed == b""
        assert fields.split(b"\r\n", 1)[0].split()[1] == b"204"
        assert b"x-archivebox-proxy-cache: HIT" in fields
        assert b"content-length:" not in fields
        assert b"transfer-encoding:" not in fields
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            stored = json.loads(
                db.execute("SELECT headers FROM responses").fetchone()[0]
            )
        assert all(name.lower() != "content-length" for name, _ in stored)
    finally:
        proxy.close()


def test_local_replay_failure_does_not_replace_origin_response(tmp_path):
    proxy = Proxy(tmp_path / "cache")
    url = "https://httpbingo.org/status/200"
    try:
        proxy.fetch(url)
        proxy.wait_stored(url)
        fields, _ = proxy.fetch(url, worker=True)
        assert b"x-archivebox-proxy-cache: HIT" in fields
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            key, raw = db.execute("SELECT key,headers FROM responses").fetchone()
            # Corrupt a real cached response's header name. Local HTTP replay
            # must fail without recording its generated 504 as the origin body.
            fields = json.loads(raw) + [["Invalid\nName", "value"]]
            db.execute(
                "UPDATE responses SET headers=? WHERE key=?", (json.dumps(fields), key)
            )
        command = [
            "curl",
            "--noproxy",
            "",
            "--silent",
            "--show-error",
            "--max-time",
            "30",
            "--proxy",
            f"http://127.0.0.1:{proxy.worker}",
            "--cacert",
            str(proxy.data / "ca/proxelar-ca.pem"),
            "--include",
        ]
        # The cache deliberately allows one second of stale native metadata.
        # Once it expires, corrupt persistent headers must still fail safely.
        time.sleep(1.05)
        failure = subprocess.run(command + [url], capture_output=True, check=True)
        assert b"504" in failure.stdout
        assert b"x-archivebox-proxy-cache: ERROR" in failure.stdout
        assert proxy.process.poll() is None

        # Real upstream failures still follow the requested cache-everything
        # policy; only failures generated inside this proxy are excluded.
        error_url = "https://httpbingo.org/status/503"
        first = subprocess.run(command + [error_url], capture_output=True, check=True)
        proxy.wait_stored(error_url, worker=True)
        repeated = subprocess.run(
            command + [error_url], capture_output=True, check=True
        )
        assert b"503" in first.stdout and b"503" in repeated.stdout
        assert b"x-archivebox-proxy-cache: ERROR" not in first.stdout
        assert b"x-archivebox-proxy-cache: HIT" in repeated.stdout
    finally:
        proxy.close()
    with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
        assert db.execute(
            "SELECT status FROM responses WHERE key=?", (key,)
        ).fetchone() == (200,)


@pytest.fixture(scope="module")
def chrome_download(tmp_path_factory):
    # Fetch Chrome once through the configured CI cache. A hosted runner
    # received only 79 MB in 30 s over the tailnet. Use the offline listener
    # as the HTTPS origin so both timed transfers measure the proxy under test.
    url = "https://storage.googleapis.com/chrome-for-testing-public/157.0.8103.38/linux64/chrome-linux64.zip"
    upstream = Proxy(
        tmp_path_factory.mktemp("chrome") / "upstream",
        "--no-record",
        "--no-replay",
        "--body-limit",
        "1073741824",
        "--worker-policy",
        "offline",
    )
    try:
        subprocess.run(
            [
                "curl",
                "--noproxy",
                "",
                "--fail",
                "--silent",
                "--show-error",
                "--speed-time",
                "30",
                "--speed-limit",
                "1",
                "--proxy",
                f"http://127.0.0.1:{upstream.port}",
                "--cacert",
                str(upstream.data / "ca/proxelar-ca.pem"),
                "--output",
                "/dev/null",
                url,
            ],
            check=True,
        )
        upstream.wait_stored(url)
        yield url, upstream
    finally:
        upstream.close()


@pytest.mark.parametrize("cancel", [False, True])
def test_large_download_and_parallel_replay_use_bounded_memory(
    tmp_path, cancel, chrome_download
):
    import hashlib
    import threading

    url, upstream = chrome_download
    digest = "8cdeb344e9b2cefe59f4aea8d1d93d5d93054c03cde217665c16fc1f62e72a66"
    proxy = Proxy(
        tmp_path / "large",
        "--no-record",
        "--no-replay",
        "--body-limit",
        "1073741824",
        "--upstream-proxy",
        f"http://127.0.0.1:{upstream.worker}",
        "--upstream-tls",
        f"ca-only:{upstream.data}/ca/proxelar-ca.pem",
    )
    stop = threading.Event()
    samples = []

    def monitor():
        # Measure the shipped CLI and its native process. File-backed
        # page cache is reclaimable; process RSS exposes whole-body heap copies.
        while not stop.is_set():
            rows = [
                [int(value) for value in line.split()]
                for line in subprocess.check_output(
                    ["ps", "-axo", "pid=,ppid=,rss="], text=True
                ).splitlines()
            ]
            pids = {proxy.process.pid}
            while children := {pid for pid, parent, _ in rows if parent in pids} - pids:
                pids.update(children)
            samples.append(sum(rss for pid, _, rss in rows if pid in pids) * 1024)
            stop.wait(0.05)

    def download(name):
        target = tmp_path / name
        fields = tmp_path / (name + ".headers")
        subprocess.run(
            [
                "curl",
                "--noproxy",
                "",
                "--fail",
                "--silent",
                "--show-error",
                "--max-time",
                "30",
                "--proxy",
                f"http://127.0.0.1:{proxy.port}",
                "--cacert",
                str(proxy.data / "ca/proxelar-ca.pem"),
                "--dump-header",
                str(fields),
                "--output",
                str(target),
                url,
            ],
            check=True,
        )
        with target.open("rb") as stream:
            assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
        return fields.read_text().lower()

    monitor_thread = threading.Thread(target=monitor)
    monitor_thread.start()
    try:
        if cancel:
            # Close an actual large origin download after its first bytes. The
            # remaining body must reach disk without a full-body heap copy or
            # another client completing the upstream request on our behalf.
            client = subprocess.Popen(
                [
                    "curl",
                    "--noproxy",
                    "",
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--max-time",
                    "30",
                    "--proxy",
                    f"http://127.0.0.1:{proxy.port}",
                    "--cacert",
                    str(proxy.data / "ca/proxelar-ca.pem"),
                    url,
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                assert client.stdout.read(4096).startswith(b"PK")
            finally:
                client.terminate()
                client.communicate(timeout=5)
            # A waiting reader must receive a HIT from the original transfer.
            # Use the same download deadline as the uninterrupted case: the
            # metadata-only wait starts too early while 203 MB is still arriving.
            assert "x-archivebox-proxy-cache: hit" in download("completed")
        else:
            assert "x-archivebox-proxy-cache: hit" not in download("cold")
        proxy.wait_stored(url)
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(download, [f"warm-{i}" for i in range(4)]))
        assert all("x-archivebox-proxy-cache: hit" in fields for fields in results)
        assert samples and max(samples) < 256 * 1024**2, max(samples, default=0)
    finally:
        stop.set()
        monitor_thread.join()
        proxy.close()


def test_concurrent_replay_burst_keeps_connections_available(tmp_path):
    proxy = Proxy(tmp_path / "burst", "--no-record", "--no-replay")
    url = "https://news.ycombinator.com/y18.svg"
    try:
        _, original = proxy.fetch(url)
        proxy.wait_stored(url)
        config = tmp_path / "curl.conf"
        config.write_text(
            "".join(
                f'url = "{url}"\noutput = "{tmp_path / str(index)}"\n'
                for index in range(2048)
            )
        )
        # One real curl process opens the burst without hundreds of load-generator
        # processes competing with the proxy. The old 128-entry internal Unix
        # accept queue returned EAGAIN under this concurrency on constrained Linux.
        result = subprocess.run(
            [
                "curl",
                "--parallel",
                "--parallel-immediate",
                "--parallel-max",
                "2048",
                "--http1.1",
                "--silent",
                "--show-error",
                "--fail",
                "--noproxy",
                "",
                "--max-time",
                "30",
                "--proxy",
                f"http://127.0.0.1:{proxy.port}",
                "--cacert",
                str(proxy.data / "ca/proxelar-ca.pem"),
                "--write-out",
                "%{http_code} %header{x-archivebox-proxy-cache}\\n",
                "--config",
                str(config),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.splitlines() == ["200 HIT"] * 2048
        assert all(
            (tmp_path / str(index)).read_bytes() == original for index in range(2048)
        )
        assert proxy.process.poll() is None
    finally:
        proxy.close()


def test_native_replay_refreshes_metadata_after_recording(tmp_path):
    proxy = Proxy(
        tmp_path / "refresh", "--no-record", "--no-replay", "--worker-policy", "record"
    )
    url = "https://httpbingo.org/uuid"
    try:
        _, original = proxy.fetch(url)
        proxy.wait_stored(url)
        for _ in range(2):
            fields, cached = proxy.fetch(url)
            assert b"x-archivebox-proxy-cache: HIT" in fields
            assert cached == original
        # The shared cache keys every header. Use two stable Accept variants
        # there while refreshing the same local key, which ignores Accept.
        fields, refreshed = proxy.fetch(
            url, worker=True, headers={"Accept": "application/json"}
        )
        assert b"x-archivebox-proxy-cache: HIT" not in fields
        assert json.loads(refreshed)["uuid"] != json.loads(original)["uuid"]
        proxy.wait_stored(url, worker=True)
        # Both listeners read the same committed metadata, so a completed store
        # must be visible on the next lookup.
        fields, cached = proxy.fetch(url)
        assert b"x-archivebox-proxy-cache: HIT" in fields
        assert cached == refreshed
    finally:
        proxy.close()
