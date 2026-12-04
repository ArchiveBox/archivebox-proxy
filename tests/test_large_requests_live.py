"""Keep interrupted real uploads bounded independently of response capture size."""

import hashlib
import json
import socket
import sqlite3
import ssl
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor

from test_proxy_live import Proxy


def test_large_interrupted_uploads_do_not_buffer_files_in_memory(tmp_path):
    # A real download provides reproducible file bytes without constructing a
    # synthetic origin. Send its prefix as an interrupted full-file upload.
    url = "https://storage.googleapis.com/chrome-for-testing-public/157.0.8103.38/linux64/chrome-linux64.zip"
    prefix = tmp_path / "chrome-prefix.zip"
    subprocess.run(
        [
            "curl",
            "--fail",
            "--silent",
            "--show-error",
            "--max-time",
            "30",
            "--range",
            "0-67108863",
            "--output",
            str(prefix),
            url,
        ],
        check=True,
    )
    assert prefix.stat().st_size == 64 * 1024**2
    with prefix.open("rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == (
            "aa6ef7b9996ee863084dcef43331691cc21807eced49970107a670e93ca436a7"
        )

    proxy = Proxy(
        tmp_path / "uploads", "--no-record", "--no-replay", "--body-limit", "1073741824"
    )
    stopped = threading.Event()
    samples = []
    ready = threading.Barrier(2)

    def monitor():
        while not stopped.is_set():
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
            stopped.wait(0.02)

    def upload(index):
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=10) as raw:
            raw.sendall(
                b"CONNECT speed.cloudflare.com:443 HTTP/1.1\r\nHost: speed.cloudflare.com:443\r\n\r\n"
            )
            fields = b""
            while not fields.endswith(b"\r\n\r\n"):
                chunk = raw.recv(1)
                assert chunk and len(fields) < 16384, fields
                fields += chunk
            assert fields.split(b"\r\n", 1)[0].split()[1] == b"200", fields
            context = ssl.create_default_context(
                cafile=str(proxy.data / "ca/proxelar-ca.pem")
            )
            with context.wrap_socket(
                raw, server_hostname="speed.cloudflare.com"
            ) as conn:
                conn.sendall(
                    (
                        f"POST /__up?archivebox-upload={index} HTTP/1.1\r\n"
                        "Host: speed.cloudflare.com\r\nContent-Type: application/zip\r\n"
                        f"Content-Length: {prefix.stat().st_size + index}\r\n\r\n"
                    ).encode()
                )
                ready.wait(timeout=10)
                sent, response = 0, b""
                with prefix.open("rb") as stream:
                    while chunk := stream.read(64 * 1024):
                        try:
                            conn.sendall(chunk)
                        except OSError as error:
                            # Preserve the failed transfer's progress and native
                            # diagnostics so CI distinguishes origin rejection
                            # from a stalled request body before cleanup.
                            error.add_note(
                                f"Upload {index} stopped after {sent} bytes.\n"
                                + proxy.log_path.read_text()[-16000:]
                            )
                            raise
                        sent += len(chunk)
                assert sent == prefix.stat().st_size
                if index == 0:
                    # Cloudflare's public speed-test endpoint reports the bytes
                    # it received, so a successful upload cannot be a partial send.
                    while b"\r\n\r\n" not in response:
                        received = conn.recv(16384)
                        assert received and len(response) < 32768, response
                        response += received
                    fields = response.lower()
                    assert fields.split(b"\r\n", 1)[0].split()[1] == b"200", response
                    assert b"cf-meta-upload-bytes: 67108864\r\n" in fields
                    assert b"x-archivebox-proxy-cache: hit" not in fields
                # Closing here deliberately interrupts the remaining upload.
                return sent

    monitor_thread = threading.Thread(target=monitor)
    monitor_thread.start()
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            sent = list(pool.map(upload, range(2)))
        assert all(count <= prefix.stat().st_size for count in sent)
        small_url = "https://news.ycombinator.com/y18.svg"
        _, payload = proxy.fetch(small_url)
        assert b"<svg" in payload
        proxy.wait_stored(small_url)
    finally:
        # Include pending completion serialization and shutdown in the peak.
        # The former implementation copied the cancelled prefix several times.
        try:
            proxy.close()
        finally:
            stopped.set()
            monitor_thread.join()
    (tmp_path / "memory.json").write_text(
        json.dumps({"max_rss": max(samples, default=0), "uploaded": sent})
    )
    assert samples and max(samples) < 256 * 1024**2, max(samples, default=0)
    with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
        assert db.execute("SELECT status FROM responses").fetchall() == [(200,)]
