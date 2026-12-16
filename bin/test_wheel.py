"""Exercise an installed wheel against live HTTPS without a source engine."""

import argparse
import http.client
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import archivebox_proxy


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def wait_for(process, condition, description):
    deadline = time.monotonic() + 20
    while not condition():
        if process.poll() is not None:
            raise AssertionError(f"Proxy exited with {process.returncode}")
        if time.monotonic() > deadline:
            raise AssertionError(f"Timed out waiting for {description}")
        time.sleep(0.05)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--install-ca", action="store_true")
    options = parser.parse_args()
    package = Path(archivebox_proxy.__file__).resolve().parent
    engine = package / "engine/archivebox-proxy-engine"
    assert engine.is_file() and os.access(engine, os.X_OK), engine
    subprocess.run([str(engine), "--help"], check=True, capture_output=True)
    cli = shutil.which("archivebox-proxy")
    assert cli, "Installed console entry point is missing"
    subprocess.run([cli, "--version"], check=True)

    with tempfile.TemporaryDirectory(prefix="archivebox-proxy-wheel-") as directory:
        root = Path(directory)
        data = root / "data"
        visitor, worker = free_port(), free_port()
        while visitor == worker:
            worker = free_port()
        # Do not inherit a developer's capture collection or transport settings.
        env = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith("PROXY_")
        }
        # Keep the installed wheel's TLS and cache checks local while routing
        # the cold request through the shared CI proxy on every platform.
        if ca_file := env.get("ARCHIVEBOX_PROXY_CA_CERT"):
            env["PROXY_UPSTREAM_PROXY"] = env["HTTPS_PROXY"]
            env["PROXY_UPSTREAM_TLS"] = f"ca-only:{ca_file}"
        env.pop("ARCHIVEBOX_DATA", None)
        env.pop("WIREGUARD_ENDPOINT", None)
        env.pop("ARCHIVEBOX_PROXY_BACKEND_TOKEN", None)
        # The trust installer prepares this same CA before starting the proxy.
        # Verify an installed native binary can initialize it independently.
        ca = data / "ca" / "proxelar-ca.pem"
        subprocess.run(
            [str(engine), "--init-ca", "--ca-dir", str(ca.parent)],
            env=env,
            check=True,
            capture_output=True,
        )
        certificate = ca.read_bytes()
        if options.install_ca:
            # Hosted runners are disposable. Exercise the real installer there
            # without silently changing a developer's local machine trust.
            subprocess.run(
                [cli, "--data", str(data), "--install-ca"],
                env=env,
                check=True,
            )
        console = root / "console.log"
        with console.open("w") as output:
            process = subprocess.Popen(
                [
                    cli,
                    "--http",
                    "--data",
                    str(data),
                    "--port",
                    str(visitor),
                    "--worker-port",
                    str(worker),
                    "--no-record",
                ],
                cwd=root,
                env=env,
                stdout=output,
                stderr=subprocess.STDOUT,
            )
            try:
                wait_for(
                    process,
                    lambda: "ArchiveBox Proxy is ready" in console.read_text(),
                    "listeners",
                )
                assert ca.read_bytes() == certificate, (
                    "Starting the proxy changed its CA"
                )
                bundle = data / "trust.pem"
                if options.install_ca and sys.platform.startswith("linux"):
                    # Linux verifies the actual refreshed system bundle. macOS
                    # uses Keychain (verified by --install-ca) independently of
                    # the Python interpreter's OpenSSL certificate collection.
                    bundle = next(
                        path
                        for path in (
                            Path("/etc/pki/tls/certs/ca-bundle.crt"),
                            Path("/etc/ssl/certs/ca-certificates.crt"),
                        )
                        if path.is_file()
                    )
                context = ssl.create_default_context(cafile=str(bundle))

                def fetch(port):
                    # CONNECT exercises TLS trust with the bundled engine. Using
                    # an explicit connection also avoids ambient NO_PROXY rules.
                    connection = http.client.HTTPSConnection(
                        "127.0.0.1", port, context=context, timeout=30
                    )
                    connection.set_tunnel("archivebox.io", 443)
                    try:
                        connection.request("GET", "/")
                        response = connection.getresponse()
                        return (
                            response.status,
                            dict(response.getheaders()),
                            response.read(),
                        )
                    finally:
                        connection.close()

                first = fetch(visitor)
                assert first[0] == 200 and b"<title>ArchiveBox</title>" in first[2], (
                    first[:2]
                )
                # Streaming EOF precedes asynchronous persistence. Observe the
                # actual store event before asserting a warm-cache request.
                log = data / "proxy.log"
                wait_for(
                    process,
                    lambda: any(
                        "STORED visitor " in line
                        and " 200 GET https://archivebox.io/" in line
                        for line in log.read_text().splitlines()
                    ),
                    "response persistence",
                )
                second = fetch(worker)
                assert second[0] == 200 and second[2] == first[2]
                headers = {key.lower(): value for key, value in second[1].items()}
                assert headers.get("x-archivebox-proxy-cache") == "HIT", headers
                print(
                    f"Installed wheel HTTPS capture and worker cache HIT: {len(first[2])} bytes"
                )
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                    assert process.returncode == 0, process.returncode
                finally:
                    print(console.read_text())
                    if (data / "proxy.log").exists():
                        print((data / "proxy.log").read_text())


if __name__ == "__main__":
    main()
