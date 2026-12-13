"""Exercise outbound routing through the configured proxy without direct egress."""

import os
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Thread

import pytest
from test_proxy_live import Proxy


@contextmanager
def serving(handler):
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join(timeout=5)


def test_upstream_error_does_not_contact_origin(tmp_path):
    requests = []
    connects = []

    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    class Upstream(BaseHTTPRequestHandler):
        def do_CONNECT(self):
            connects.append(self.path)
            self.send_error(503)

    with serving(Origin) as origin, serving(Upstream) as upstream:
        endpoint = f"http://{origin}/known-origin"
        env = {**os.environ, "PROXY_UPSTREAM_PROXY": f"http://{upstream}"}
        proxy = Proxy(
            tmp_path / "chained",
            "--http",
            "--no-record",
            "--no-replay",
            "--no-cache",
            env=env,
        )
        try:
            with pytest.raises(AssertionError, match=r"curl: \("):
                proxy.fetch(endpoint)
            assert connects == [origin]
            assert not requests
        finally:
            proxy.close()
