"""Verify transparent HTTPS through a real WireGuard container and public origin."""

import subprocess
import time
from uuid import uuid4

from test_proxy_live import Proxy, port


def test_wireguard_https_verifies_hostname_and_reuses_cache(tmp_path):
    listener = port()
    proxy = Proxy(
        tmp_path / "proxy",
        "--wireguard",
        "--bind",
        "0.0.0.0",
        "--wireguard-endpoint",
        f"host.docker.internal:{listener}",
        "--no-record",
        "--no-replay",
        "--cache-key-headers",
        "*",
        "--cache-respect-headers",
        "--public-only",
        listen_port=listener,
    )
    name = "archivebox-proxy-wireguard-" + uuid4().hex
    config = tmp_path / "client/wg_confs/wg0.conf"
    config.parent.mkdir(parents=True)
    config.write_bytes((proxy.data / "ca/proxelar-wg.conf").read_bytes())
    config.chmod(0o600)
    try:
        subprocess.run(
            [
                "docker",
                "run",
                "--detach",
                "--name",
                name,
                "--cap-add",
                "NET_ADMIN",
                "--sysctl",
                "net.ipv4.conf.all.src_valid_mark=1",
                "--add-host",
                "host.docker.internal:host-gateway",
                "--volume",
                f"{config.parents[1]}:/config",
                "--volume",
                f"{proxy.data / 'ca/proxelar-ca.pem'}:/proxy-ca.pem:ro",
                "lscr.io/linuxserver/wireguard:1.0.20260223-r0-ls131",
            ],
            check=True,
            # Docker reports pull and startup failures on stderr. Let pytest
            # show the daemon's explanation alongside the exit status.
            stdout=subprocess.DEVNULL,
        )
        # wg-quick installs the real kernel interface and policy routes. Wait
        # for that setup, then require the first HTTPS request to work outright.
        deadline = time.monotonic() + 30
        while True:
            result = subprocess.run(
                ["docker", "exec", name, "test", "-f", "/run/activeconfs"],
                capture_output=True,
                check=False,
            )
            if result.returncode == 0:
                break
            if time.monotonic() >= deadline:
                logs = subprocess.check_output(["docker", "logs", name], text=True)
                raise AssertionError(
                    f"WireGuard did not configure its interface:\n{logs}"
                )
            time.sleep(0.1)
        # HN's front page is private; its real public SVG is reusable under the
        # shared-cache policy while still requiring DNS-name TLS verification.
        url = "https://news.ycombinator.com/y18.svg"
        command = [
            "docker",
            "exec",
            name,
            "curl",
            "--fail-with-body",
            "--silent",
            "--show-error",
            "--max-time",
            "30",
            "--cacert",
            "/proxy-ca.pem",
            "--dump-header",
            "-",
            url,
        ]
        first = subprocess.check_output(command)
        assert b"<svg" in first
        proxy.wait_stored(url)
        repeated = subprocess.check_output(command)
        fields, body = repeated.split(b"\r\n\r\n", 1)
        assert b"x-archivebox-proxy-cache: HIT" in fields
        assert body == first.split(b"\r\n\r\n", 1)[1]
    finally:
        subprocess.run(
            ["docker", "rm", "--force", name], check=False, capture_output=True
        )
        proxy.close()
