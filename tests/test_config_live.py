"""Independent recording, native cache and archive replay via the real CLI."""

import itertools
import json
import os
import pty
import select
import shlex
import shutil
import sqlite3
import subprocess
import sys
import termios
import time
from pathlib import Path

import pytest
from test_proxy_live import ROOT, Proxy, port

FIXTURES = Path(__file__).parent / "fixtures"
URL = "https://news.ycombinator.com/y18.svg"
NAVIGATION = {"Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}


@pytest.mark.parametrize(
    "archive", [None, "responses", "archivewebpage", "empty", "uncached", "filtered"]
)
def test_tui_interception_preserves_cache_and_restores_terminal(tmp_path, archive):
    listener = port()
    worker = port(exclude=listener)
    data = tmp_path / "proxy"
    command = [
        "uv",
        "run",
        "archivebox-proxy",
        "--interface",
        "tui",
        "--data",
        str(data),
        "--port",
        str(listener),
        "--worker-port",
        str(worker),
        "--no-record",
    ]
    if archive == "empty":
        collection = tmp_path / "collection"
        collection.mkdir()
        command += ["--archive", str(collection)]
    elif archive == "uncached":
        command += ["--no-cache", "--no-replay"]
    elif archive == "filtered":
        rules = tmp_path / "rules.json"
        rules.write_text(json.dumps({"cache_filter": "status:3xx"}))
        command += ["--rules", str(rules), "--no-replay"]
    elif archive:
        command += ["--archive", str(FIXTURES / archive), "--policy", "offline"]
    else:
        command += ["--no-replay"]
    # script creates a real controlling terminal without forking the threaded
    # pytest interpreter, which can deadlock process startup on macOS.
    terminal, slave = pty.openpty()
    termios.tcsetwinsize(terminal, (32, 160))
    script = (
        ["script", "-q", "/dev/null", *command]
        if sys.platform == "darwin"
        else ["script", "-q", "-e", "-c", shlex.join(command), "/dev/null"]
    )
    process = subprocess.Popen(
        script,
        cwd=ROOT,
        env={**os.environ, "TERM": "xterm-256color"},
        stdin=slave,
        stdout=slave,
        stderr=slave,
    )
    os.close(slave)
    captured = bytearray()
    request = None

    def screen_contains(text):
        deadline = time.monotonic() + 15
        while text not in captured and time.monotonic() < deadline:
            if select.select([terminal], [], [], 0.1)[0]:
                captured.extend(os.read(terminal, 65536))
        assert text in captured, captured.decode(errors="replace")

    try:
        screen_contains(b"archivebox-proxy")
        screen_contains(b"Powered by")
        screen_contains(b"Source")
        screen_contains(b"bodies")
        screen_contains(b"lookups")
        assert (
            captured.index(b"Size")
            < captured.index(b"Source")
            < captured.index(b"Duration")
        )
        os.write(terminal, b"i")
        screen_contains(b"INTERCEPT")
        curl = [
            "curl",
            "--fail",
            "--silent",
            "--show-error",
            "--max-time",
            "20",
            "--noproxy",
            "",
            "--proxy",
            f"http://127.0.0.1:{listener}",
            "--cacert",
            str(data / "ca/proxelar-ca.pem"),
            URL,
        ]
        request = subprocess.Popen(curl, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        screen_contains(b"news.ycombinator.com")
        assert request.poll() is None
        os.write(terminal, b"fi")
        body, errors = request.communicate(timeout=20)
        assert request.returncode == 0, errors
        assert b"<svg" in body
        screen_contains(
            {
                None: b"web",
                "empty": b"web",
                "uncached": b"web",
                "filtered": b"web",
                "responses": b"responses",
                "archivewebpage": b"wacz",
            }[archive]
        )
        if archive in (None, "empty"):
            screen_contains("💾".encode())
        else:
            assert "💾".encode() not in captured
        deadline = time.monotonic() + 10
        while (
            archive in (None, "empty")
            and "STORED" not in (data / "proxy.log").read_text()
            and time.monotonic() < deadline
        ):
            time.sleep(0.05)
        replay = subprocess.run(
            [*curl, "--include"], capture_output=True, timeout=20, check=False
        )
        assert replay.returncode == 0, replay.stderr
        cached = archive not in ("uncached", "filtered")
        assert (b"x-archivebox-proxy-cache: HIT" in replay.stdout) == cached
        assert (b"x-archivebox-proxy-source: disk cache" in replay.stdout) == cached
        assert replay.stdout.endswith(body)
        if cached:
            screen_contains(b"disk")
        else:
            assert "💾".encode() not in captured
        if archive is None:
            # A client reset before headers produces a synthetic completion for
            # the inspector, not an HTTP 502 received from the upstream server.
            delayed = "https://httpbingo.org/delay/3?cancel-tui-before-headers=1"
            request = subprocess.Popen(
                [*curl[:-1], "--http2", delayed],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            deadline = time.monotonic() + 10
            while delayed not in (data / "proxy.log").read_text():
                assert time.monotonic() < deadline
                time.sleep(0.01)
            assert request.poll() is None
            request.terminate()
            cancelled_body, _ = request.communicate(timeout=5)
            assert cancelled_body == b""
            screen_contains(b"internal")
        health = subprocess.run(
            [*curl[:-1], "--include", "https://archivebox-proxy.localhost/health"],
            capture_output=True,
            timeout=20,
            check=False,
        )
        assert health.returncode == 0, health.stderr
        assert b"x-archivebox-proxy-source: proxy" in health.stdout
        assert health.stdout.endswith(b'{"status":"ok"}\n')
        os.write(terminal, b"q")
        screen_contains(b"\x1b[?1049l")
        assert process.wait(timeout=10) == 0
    finally:
        if request is not None and request.poll() is None:
            request.kill()
            request.communicate()
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        os.close(terminal)


def test_cli_runs_one_native_process_without_python_controller(tmp_path):
    proxy = Proxy(tmp_path / "native-process", "--no-record", "--no-replay")
    try:
        # Inspect the real CLI after both listeners are serving. uv may retain
        # its launcher, but the installed Python entry point must have exec'd
        # the native executable instead of remaining as a controller process.
        _, health = proxy.fetch("https://archivebox-proxy.localhost/health")
        assert json.loads(health) == {"status": "ok"}
        rows = [
            line.split(maxsplit=2)
            for line in subprocess.check_output(
                ["ps", "-axo", "pid=,ppid=,comm="], text=True
            ).splitlines()
        ]
        processes = {int(pid): (int(parent), command) for pid, parent, command in rows}
        descendants = {proxy.process.pid}
        while True:
            found = {
                pid for pid, (parent, _) in processes.items() if parent in descendants
            }
            if found <= descendants:
                break
            descendants.update(found)
        names = {}
        for pid in descendants:
            # Linux comm can truncate long names; /proc exposes the actual
            # executable. macOS ps returns the executable's full command path.
            executable = Path(f"/proc/{pid}/exe")
            names[pid] = (
                executable.resolve().name
                if executable.exists()
                else Path(processes[pid][1]).name
            )
        assert list(names.values()).count("archivebox-proxy-engine") == 1, names
        assert set(names.values()) <= {"uv", "archivebox-proxy-engine"}, names
        _, health = proxy.fetch(
            "https://archivebox-proxy.localhost/health", worker=True
        )
        assert json.loads(health) == {"status": "ok"}
        assert proxy.process.poll() is None
    finally:
        proxy.close()


@pytest.mark.parametrize(
    "record,caching,replay", list(itertools.product((False, True), repeat=3))
)
def test_independent_environment_controls(tmp_path, record, caching, replay):
    collection = tmp_path / "collection"
    shutil.copytree(FIXTURES / "responses", collection / "responses")
    output = tmp_path / "captured.svg"
    hook = [
        "curl",
        "--fail-with-body",
        "--silent",
        "--show-error",
        "--noproxy",
        "",
        "--output",
        str(output),
        "{url}",
    ]
    env = {
        **os.environ,
        "PROXY_RECORD": str(record).lower(),
        "PROXY_CACHE": str(caching).lower(),
        "PROXY_REPLAY": str(replay).lower(),
        "PROXY_ARCHIVE": str(collection),
        "PROXY_HOOK": json.dumps(hook),
    }
    proxy = Proxy(tmp_path / "cache", env=env)
    try:
        fields, original = proxy.fetch(URL, headers=NAVIGATION)
        assert b"<svg" in original
        assert (b"x-archivebox-proxy-cache: HIT" in fields) == replay
        if caching and not replay:
            proxy.wait_stored(URL)
        fields, repeated = proxy.fetch(URL, worker=True)
        assert repeated == original
        assert (b"x-archivebox-proxy-cache: HIT" in fields) == (caching or replay)
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            assert (
                bool(db.execute("SELECT count(*) FROM responses").fetchone()[0])
                == caching
            )
            assert db.execute("SELECT count(*) FROM queue").fetchone()[0] == int(record)
        if record:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
                    row = db.execute("SELECT submitted,error FROM queue").fetchone()
                if row[0] is not None and row[1] is None:
                    break
                time.sleep(0.05)
            else:
                log = proxy.data / "hooks.log"
                raise AssertionError(
                    (
                        row,
                        log.read_text()
                        if log.exists()
                        else "No hook output was created",
                    )
                )
            assert output.read_bytes() == original
        else:
            assert not output.exists()
            assert not (proxy.data / "hooks.jsonl").exists()
            assert not (proxy.data / "navigations.jsonl").exists()
        if not caching:
            assert not list((proxy.data / "bodies").iterdir())
    finally:
        proxy.close()


def test_flags_override_environment_and_offline_never_forwards(tmp_path):
    env = {
        **os.environ,
        "PROXY_CACHE": "false",
        "PROXY_RECORD": "invalid",
        "PROXY_REPLAY": "true",
        "PROXY_HOOK": "invalid",
    }
    command = ["curl", "--head", "{url}"]
    proxy = Proxy(
        tmp_path / "cache",
        "--cache",
        "--no-record",
        "--no-replay",
        "--hook",
        json.dumps(command),
        env=env,
    )
    try:
        proxy.fetch(URL)
        proxy.wait_stored(URL)
        fields, _ = proxy.fetch(URL, worker=True)
        assert b"x-archivebox-proxy-cache: HIT" in fields
        assert not (proxy.data / "hooks.jsonl").exists()
    finally:
        proxy.close()
    proxy = Proxy(
        tmp_path / "cache",
        "--no-cache",
        "--no-record",
        "--no-replay",
        "--policy",
        "offline",
    )
    try:
        result = subprocess.run(
            [
                "curl",
                "--silent",
                "--show-error",
                "--noproxy",
                "",
                "--proxy",
                f"http://127.0.0.1:{proxy.worker}",
                "--cacert",
                str(proxy.data / "ca/proxelar-ca.pem"),
                "--write-out",
                "%{http_code}",
                URL,
            ],
            capture_output=True,
            check=True,
        )
        assert result.stdout == b"Archive replay miss504"
    finally:
        proxy.close()
    # HTTP completion can precede the asynchronous log writer. Normal shutdown
    # drains that queue, so inspect the access log after the CLI has exited.
    log = (tmp_path / "cache.log").read_text()
    assert "BLOCK worker" in log


@pytest.mark.parametrize(
    "name,value",
    [
        ("PROXY_CACHE", "maybe"),
        ("PROXY_CACHE", ""),
        ("PROXY_POLICY", "invalid"),
        ("PROXY_MODE", "invalid"),
    ],
)
def test_invalid_environment_value_fails_clearly(name, value):
    result = subprocess.run(
        ["uv", "run", "archivebox-proxy"],
        cwd=ROOT,
        env={**os.environ, name: value},
        capture_output=True,
        check=False,
    )
    assert result.returncode == 2
    assert name.encode() + b" must be " in result.stderr


def test_socks_flag_overrides_environment_and_reuses_https_capture(tmp_path):
    proxy = Proxy(
        tmp_path / "cache", "--socks", env={**os.environ, "PROXY_MODE": "dns"}
    )
    try:
        result = subprocess.run(
            [
                "curl",
                "--fail-with-body",
                "--silent",
                "--show-error",
                "--max-time",
                "30",
                "--noproxy",
                "",
                "--proxy",
                f"socks5h://127.0.0.1:{proxy.port}",
                "--cacert",
                str(proxy.data / "ca/proxelar-ca.pem"),
                URL,
            ],
            capture_output=True,
            check=True,
        )
        assert b"<svg" in result.stdout
        proxy.wait_stored(URL)
        fields, body = proxy.fetch(URL, worker=True)
        assert b"x-archivebox-proxy-cache: HIT" in fields
        assert body == result.stdout
        assert (
            f"SOCKS5 proxy: socks5h://127.0.0.1:{proxy.port}"
            in (tmp_path / "cache.log").read_text()
        )
    finally:
        proxy.close()


def test_wireguard_flag_produces_importable_configuration(tmp_path):
    proxy = Proxy(tmp_path / "cache", "--wireguard")
    try:
        config = (proxy.data / "ca/proxelar-wg.conf").read_text()
        assert "[Interface]" in config and "[Peer]" in config
        assert f"Endpoint = 127.0.0.1:{proxy.port}" in config
        assert "PrivateKey = " in config and "PublicKey = " in config
        assert "AllowedIPs = 0.0.0.0/0" in config
        assert (
            "Import the client configuration in WireGuard"
            in (tmp_path / "cache.log").read_text()
        )
    finally:
        proxy.close()


def test_export_existing_ca_to_stdout_or_file_without_running_proxy(tmp_path):
    proxy = Proxy(tmp_path / "cache")
    proxy.close()
    certificate = (proxy.data / "ca/proxelar-ca.pem").read_bytes()
    env = {
        **os.environ,
        "PROXY_DATA": str(proxy.data),
        "PROXY_ENGINE": str(tmp_path / "no-installed-executable"),
    }
    command = ["uv", "run", "archivebox-proxy", "--export-ca"]
    result = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, check=True)
    assert result.stdout == certificate
    assert b"PRIVATE KEY" not in result.stdout
    output = tmp_path / "exported.pem"
    result = subprocess.run(
        [*command, str(output)], cwd=ROOT, env=env, capture_output=True, check=True
    )
    assert output.read_bytes() == certificate
    assert result.stdout == b""


def test_export_missing_ca_fails_without_creating_data(tmp_path):
    data = tmp_path / "not-started"
    result = subprocess.run(
        ["uv", "run", "archivebox-proxy", "--data", str(data), "--export-ca"],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    assert result.returncode == 1
    assert result.stdout == b""
    assert b"Certificate not found:" in result.stderr
    assert b"ArchiveBox Proxy is ready" in result.stderr
    assert not data.exists()


def test_offline_worker_and_public_destination_filter(tmp_path):
    from test_proxy_live import Proxy

    proxy = Proxy(
        tmp_path / "ci",
        "--no-record",
        "--no-replay",
        "--worker-policy",
        "offline",
        "--public-only",
        "--cache-key-headers",
        "*",
    )
    try:
        for worker in (False, True):
            _, payload = proxy.fetch(
                "https://archivebox-proxy.localhost/health", worker=worker
            )
            assert json.loads(payload) == {"status": "ok"}
        url = "https://news.ycombinator.com/y18.svg"
        _, original = proxy.fetch(url)
        proxy.wait_stored(url)
        fields, replayed = proxy.fetch(url, worker=True)
        assert b"x-archivebox-proxy-cache: HIT" in fields and replayed == original
        for port, target, status in (
            (proxy.port, "http://169.254.169.254/", "403"),
            (proxy.port, "http://localhost/", "403"),
            (proxy.worker, "https://httpbingo.org/get?offline-cache-miss", "504"),
        ):
            result = subprocess.run(
                [
                    "curl",
                    "--silent",
                    "--show-error",
                    "--noproxy",
                    "",
                    "--proxy",
                    f"http://127.0.0.1:{port}",
                    "--max-time",
                    "5",
                    "--cacert",
                    str(proxy.data / "ca/proxelar-ca.pem"),
                    "--output",
                    "/dev/null",
                    "--write-out",
                    "%{http_code}",
                    target,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            assert result.returncode == 0 and result.stdout == status, result
    finally:
        proxy.close()
