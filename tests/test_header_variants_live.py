"""Exercise shared-cache identity and representation matching against live origins."""

import gzip
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

import pytest
from test_proxy_live import Proxy


@pytest.mark.parametrize(
    "response_headers",
    [
        {
            "Set-Cookie": "session=new-user; Secure; HttpOnly",
            "Cache-Control": "public, max-age=86400",
        },
        {"Cache-Control": "private, max-age=86400"},
        {"Cache-Control": "no-store, max-age=86400"},
    ],
)
def test_shared_cache_does_not_reuse_session_or_private_responses(
    tmp_path, response_headers
):
    url = "https://httpbingo.org/response-headers?" + urlencode(response_headers)
    data = tmp_path / "shared"
    arguments = ("--cache-key-headers", "*", "--no-record", "--no-replay")
    # Enabling shared-cache restrictions must also cover rows saved previously
    # by the force-cache mode, including the offline capture listener.
    proxy = Proxy(data, *arguments)
    try:
        proxy.fetch(url)
        proxy.wait_stored(url)
    finally:
        proxy.close()
    proxy = Proxy(
        data, *arguments, "--cache-respect-headers", "--worker-policy", "offline"
    )
    try:
        with pytest.raises(AssertionError, match="returned error: 504"):
            proxy.fetch(url, worker=True)
        # A new URL also checks writes: the next online request must reach the
        # origin instead of distributing one visitor's new session cookie.
        for _ in range(2):
            fields, _ = proxy.fetch(url + "&X-Test=shared-cache")
            assert b"x-archivebox-proxy-cache: HIT" not in fields
            for name, value in response_headers.items():
                assert f"{name.lower()}: {value}".encode() in fields.split(b"\r\n")
        with pytest.raises(AssertionError, match="returned error: 504"):
            proxy.fetch(url + "&X-Test=shared-cache", worker=True)
    finally:
        proxy.close()


def test_public_cache_can_omit_set_cookie_without_changing_live_headers(tmp_path):
    rules = tmp_path / "rules.json"
    rules.write_text(
        json.dumps(
            {
                "cache_strip_set_cookie_filter": "method:GET & status:200 & url:scope=packages"
            }
        )
    )
    proxy = Proxy(
        tmp_path / "public",
        "--no-record",
        "--no-replay",
        "--worker-policy",
        "offline",
        "--cache-respect-headers",
        "--rules",
        str(rules),
    )
    try:

        def url(scope, policy):
            return "https://httpbingo.org/response-headers?" + urlencode(
                {
                    "scope": scope,
                    "Cache-Control": policy + ", max-age=604800",
                    "Set-Cookie": ["first=one", "second=two"],
                },
                doseq=True,
            )

        package = url("packages", "public")
        fields, body = proxy.fetch(package)
        assert fields.count(b"set-cookie:") == 2
        proxy.wait_stored(package)
        headers, cached = proxy.fetch(package, worker=True)
        assert b"x-archivebox-proxy-cache: HIT" in headers
        assert b"set-cookie:" not in headers
        assert body == cached
        for excluded in (
            url("other", "public"),
            url("packages", "must-revalidate"),
            url("packages", "private"),
            url("packages", "public, no-store"),
        ):
            fields, _ = proxy.fetch(excluded)
            assert fields.count(b"set-cookie:") == 2
            with pytest.raises(AssertionError, match="returned error: 504"):
                proxy.fetch(excluded, worker=True)
    finally:
        proxy.close()


@pytest.mark.parametrize("respect_headers", [False, True])
def test_conditional_get_reuses_cached_response_offline(tmp_path, respect_headers):
    proxy = Proxy(
        tmp_path / "conditional",
        "--cache-key-headers",
        "*",
        "--no-record",
        "--no-replay",
        "--worker-policy",
        "offline",
        *(["--cache-respect-headers"] if respect_headers else []),
    )
    # npm now issues a Cloudflare cookie, so its response is intentionally
    # excluded in shared-cache mode. This live endpoint supplies both validators
    # without assigning a session.
    url = "https://httpbingo.org/cache"
    headers = {"Accept": "application/json", "Accept-Encoding": "identity"}
    try:
        fields, original = proxy.fetch(url, headers=headers)
        assert json.loads(original)["url"] == url
        proxy.wait_stored(url)
        response_headers = dict(
            line.split(b": ", 1) for line in fields.split(b"\r\n")[1:]
        )
        # Both conditional requests must select the same saved representation
        # in force-cache mode, while respect-headers retains their identities.
        for conditional in (
            {"If-None-Match": response_headers[b"etag"].decode()},
            {"If-Modified-Since": response_headers[b"last-modified"].decode()},
        ):
            if respect_headers:
                with pytest.raises(AssertionError, match="returned error: 504"):
                    proxy.fetch(url, worker=True, headers={**headers, **conditional})
                continue
            repeated, replayed = proxy.fetch(
                url, worker=True, headers={**headers, **conditional}
            )
            assert b"x-archivebox-proxy-cache: HIT" in repeated
            assert repeated.split(b"\r\n", 1)[0].split()[1] == b"200"
            assert replayed == original
    finally:
        proxy.close()


def test_concurrent_cookie_and_authorization_variants_are_isolated(tmp_path):
    proxy = Proxy(
        tmp_path / "identities",
        "--cache-key-headers",
        "*",
        "--no-record",
        "--no-replay",
    )
    url = "https://httpbingo.org/post"
    variants = [
        {
            "Cookie": f"session=user-{cookie}; theme=dark",
            "Authorization": f"Bearer token-{auth}",
        }
        for cookie in range(4)
        for auth in range(2)
    ]
    try:

        def fetch(index):
            fields, payload = proxy.fetch(
                url, payload="operation=inspect", headers=variants[index]
            )
            observed = json.loads(payload)
            for name, value in variants[index].items():
                assert observed["headers"][name] == [value]
            assert observed["form"] == {"operation": ["inspect"]}
            return index, fields, payload

        with ThreadPoolExecutor(max_workers=32) as pool:
            responses = list(pool.map(fetch, list(range(8)) * 4))
        assert (
            sum(
                b"x-archivebox-proxy-cache: HIT" in fields for _, fields, _ in responses
            )
            == 24
        )
        for index in range(8):
            bodies = {body for number, _, body in responses if number == index}
            assert len(bodies) == 1
            _, fields, replay = fetch(index)
            assert b"x-archivebox-proxy-cache: HIT" in fields
            assert replay in bodies
    finally:
        proxy.close()


def test_duplicate_cookie_order_and_header_case_keep_matching_semantics(tmp_path):
    proxy = Proxy(
        tmp_path / "headers", "--cache-key-headers", "*", "--no-record", "--no-replay"
    )
    url = "https://httpbingo.org/headers"
    try:
        previous = None
        for cookies in (
            ["session=first", "session=second"],
            ["session=second", "session=first"],
        ):
            fields, payload = proxy.fetch(
                url, headers={"Cookie": cookies, "X-Variant": "MiXeD"}
            )
            assert b"x-archivebox-proxy-cache: HIT" not in fields
            echoed = json.loads(payload)["headers"]
            # HTTP/2 may split Cookie fields; the origin joins them with '; '.
            # Preserve the duplicate cookie order that selects the session.
            assert "; ".join(echoed["Cookie"]) == "; ".join(cookies)
            assert echoed["X-Variant"] == ["MiXeD"]
            assert payload != previous
            proxy.wait_stored(url)
            fields, replayed = proxy.fetch(
                url, headers={"cookie": cookies, "x-variant": "MiXeD"}
            )
            assert b"x-archivebox-proxy-cache: HIT" in fields
            assert replayed == payload
            previous = payload
    finally:
        proxy.close()


def test_range_gzip_and_head_replay_preserve_wire_representation(tmp_path):
    proxy = Proxy(
        tmp_path / "representations",
        "--cache-key-headers",
        "*",
        "--no-record",
        "--no-replay",
    )
    try:
        for encoding in ("identity", "gzip"):
            url = "https://httpbingo.org/gzip"
            headers = {"Accept-Encoding": encoding}
            fields, original = proxy.fetch(url, headers=headers)
            assert b"x-archivebox-proxy-cache: HIT" not in fields
            assert b"content-encoding: gzip" in fields
            assert json.loads(gzip.decompress(original))["gzipped"] is True
            proxy.wait_stored(url)
            repeated, replayed = proxy.fetch(url, headers=headers)
            assert b"x-archivebox-proxy-cache: HIT" in repeated
            assert replayed == original

        url = "https://httpbingo.org/range/4096"
        originals = []
        for byte_range, start, end in (
            ("bytes=0-127", 0, 127),
            ("bytes=128-255", 128, 255),
            ("bytes=-128", 3968, 4095),
        ):
            fields, payload = proxy.fetch(url, headers={"Range": byte_range})
            assert b"x-archivebox-proxy-cache: HIT" not in fields
            assert fields.split(b"\r\n", 1)[0].split()[1] == b"206"
            assert f"content-range: bytes {start}-{end}/4096".encode() in fields
            assert len(payload) == 128
            proxy.wait_stored(url)
            fields, replayed = proxy.fetch(url, headers={"Range": byte_range})
            assert b"x-archivebox-proxy-cache: HIT" in fields
            assert replayed == payload
            originals.append(payload)
        assert originals[0] != originals[1]

        command = [
            "curl",
            "--noproxy",
            "",
            "--fail",
            "--silent",
            "--show-error",
            "--max-time",
            "10",
            "--proxy",
            f"http://127.0.0.1:{proxy.port}",
            "--cacert",
            str(proxy.data / "ca/proxelar-ca.pem"),
            "--head",
            url,
        ]
        cold = subprocess.check_output(command)
        assert b"x-archivebox-proxy-cache: HIT" not in cold
        proxy.wait_stored(url, method="HEAD")
        warm = subprocess.check_output(command)
        assert b"x-archivebox-proxy-cache: HIT" in warm
        assert b"content-length: 4096" in warm.lower()
        assert warm.endswith(b"\r\n\r\n")
    finally:
        proxy.close()


def test_http1_and_http2_share_identical_representations(tmp_path):
    proxy = Proxy(
        tmp_path / "protocols", "--cache-key-headers", "*", "--no-record", "--no-replay"
    )
    url = "https://httpbingo.org/gzip"
    try:
        bodies = []
        for number, protocol in enumerate(("1.1", "2", "1.1", "2")):
            target, fields = tmp_path / f"body-{number}", tmp_path / f"headers-{number}"
            result = subprocess.run(
                [
                    "curl",
                    "--noproxy",
                    "",
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--max-time",
                    "10",
                    "--http" + protocol,
                    "--proxy",
                    f"http://127.0.0.1:{proxy.port}",
                    "--cacert",
                    str(proxy.data / "ca/proxelar-ca.pem"),
                    "--header",
                    "Accept-Encoding: gzip",
                    "--output",
                    str(target),
                    "--dump-header",
                    str(fields),
                    "--write-out",
                    "%{http_version}",
                    url,
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            assert result.stdout == protocol
            body = target.read_bytes()
            assert json.loads(gzip.decompress(body))["gzipped"] is True
            bodies.append(body)
            assert (
                b"x-archivebox-proxy-cache: hit" in fields.read_bytes().lower()
            ) == (number > 0)
            if number == 0:
                proxy.wait_stored(url)
        assert len(set(bodies)) == 1
    finally:
        proxy.close()


@pytest.mark.parametrize("respect_headers", [False, True])
def test_cache_policy_for_control_responses_and_expired_credentials(
    tmp_path, respect_headers
):
    import sqlite3
    import time
    from urllib.parse import quote, urlencode

    proxy = Proxy(
        tmp_path / "restrictions",
        "--cache-key-headers",
        "*",
        "--no-record",
        "--no-replay",
        "--worker-policy",
        "offline",
        *(["--cache-respect-headers"] if respect_headers else []),
    )
    restrictions = [
        {"Cache-Control": "no-store"},
        {"Cache-Control": "no-cache"},
        {"Cache-Control": "private", "Set-Cookie": "session=temporary"},
        {"Cache-Control": "max-age=0"},
        {"Cache-Control": "max-age=3600,s-maxage=0"},
        {"Cache-Control": "max-age=3600,max-age=60"},
        {"Vary": "*"},
        {"Vary": "Accept, *"},
        {"x-xet-token-expiration": "1"},
        {"x-xet-token-expiration": "invalid"},
    ]
    urls = [
        "https://httpbingo.org/response-headers?" + urlencode(fields)
        for fields in restrictions
    ]
    signatures = [
        {"sig": "expired", "se": "2020-01-01T00:00:00Z"},
        {
            "X-Amz-Signature": "expired",
            "X-Amz-Date": "20200101T000000Z",
            "X-Amz-Expires": "60",
        },
        {
            "X-Goog-Signature": "expired",
            "X-Goog-Date": "20200101T000000Z",
            "X-Goog-Expires": "60",
        },
        {"GoogleAccessId": "public-test", "Signature": "expired", "Expires": "1"},
    ]
    urls += [
        "https://httpbingo.org/redirect-to?url="
        + quote("https://httpbingo.org/get?" + urlencode(fields), safe="")
        for fields in signatures
    ]
    try:
        for url in urls:
            fields, content = proxy.fetch(url)
            assert b"x-archivebox-proxy-cache: HIT" not in fields
            if not respect_headers:
                # Signed links and private/no-store responses must survive
                # offline replay by default. A second online request could hide
                # a missing cache entry by silently fetching the origin again.
                proxy.wait_stored(url)
                repeated, replayed = proxy.fetch(url, worker=True)
                assert b"x-archivebox-proxy-cache: HIT" in repeated
                assert replayed == content
                if "/redirect-to?" in url:
                    # Missing targets need fresh credentials. Once the target
                    # is cached, expiry must not force an upstream refresh.
                    refreshed, _ = proxy.fetch(url)
                    assert b"x-archivebox-proxy-cache: HIT" not in refreshed
                    location = next(
                        line.split(b": ", 1)[1].decode()
                        for line in fields.split(b"\r\n")
                        if line.startswith(b"location: ")
                    )
                    _, target = proxy.fetch(location)
                    proxy.wait_stored(location)
                    cached, _ = proxy.fetch(url)
                    assert b"x-archivebox-proxy-cache: HIT" in cached
                    _, replayed_target = proxy.fetch(location, worker=True)
                    assert replayed_target == target
                continue
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                log = proxy.log_path.read_text()
                if any(
                    " INFO UNCACHED " in line and line.endswith(" GET " + url)
                    for line in log.splitlines()
                ):
                    break
                time.sleep(0.01)
            else:
                raise AssertionError(log)
            repeated, _ = proxy.fetch(url)
            assert b"x-archivebox-proxy-cache: HIT" not in repeated
        with sqlite3.connect(proxy.data / "cache.sqlite3") as db:
            assert db.execute("SELECT count(*) FROM responses").fetchone()[0] == (
                0 if respect_headers else len(urls) + len(signatures)
            )
    finally:
        proxy.close()


def test_respect_headers_bounds_retention_and_old_cache_entries(tmp_path):
    import sqlite3
    import time
    from datetime import UTC, datetime, timedelta
    from urllib.parse import quote, urlencode

    data = tmp_path / "retention"
    url = "https://httpbingo.org/response-headers?Cache-Control=no-store"
    proxy = Proxy(data, "--no-record", "--no-replay")
    try:
        proxy.fetch(url)
        proxy.wait_stored(url)
    finally:
        proxy.close()
    proxy = Proxy(
        data,
        "--no-record",
        "--no-replay",
        "--cache-respect-headers",
        "--cache-ttl",
        "259200",
        # The remaining lifetime assertion requires a fresh Date. A shared
        # replay can already be older than the entire ten-minute lifetime.
        direct=True,
    )
    try:
        # Turning on HTTP cache restrictions also applies to previously saved
        # entries; otherwise an old session would survive until its archive TTL.
        fields, _ = proxy.fetch(url)
        assert b"x-archivebox-proxy-cache: HIT" not in fields
        deadline = datetime.now(UTC) + timedelta(seconds=120)
        target = "https://httpbingo.org/get?" + urlencode(
            {"sig": "public-test", "se": deadline.isoformat()}
        )
        redirect = "https://httpbingo.org/redirect-to?url=" + quote(target, safe="")
        proxy.fetch(redirect)
        proxy.wait_stored(redirect)
        fields, _ = proxy.fetch(redirect)
        assert b"x-archivebox-proxy-cache: HIT" in fields
        with sqlite3.connect(data / "cache.sqlite3") as db:
            expiry = db.execute(
                "SELECT expires FROM responses WHERE status=302"
            ).fetchone()[0]
        assert time.time() < expiry <= deadline.timestamp()
        fresh = "https://httpbingo.org/response-headers?Cache-Control=max-age%3D600"
        proxy.fetch(fresh)
        proxy.wait_stored(fresh)
        with sqlite3.connect(data / "cache.sqlite3") as db:
            expiry = db.execute(
                "SELECT expires FROM responses WHERE status=200 ORDER BY rowid DESC LIMIT 1"
            ).fetchone()[0]
        assert 590 < expiry - time.time() <= 600
    finally:
        proxy.close()


def test_cache_key_headers_apply_only_to_matching_requests(tmp_path):
    rules = tmp_path / "rules.json"
    rules.write_text(
        json.dumps(
            {
                "cache_key_headers_filter": "method:GET & path:/-/ & !request-header:authorization"
            }
        )
    )
    proxy = Proxy(
        tmp_path / "downloads",
        "--no-record",
        "--no-replay",
        "--worker-policy",
        "offline",
        "--cache-key-headers",
        "range,accept-encoding",
        "--rules",
        str(rules),
    )
    url = "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz"
    try:
        # A public download must share one in-flight request across browsers.
        def download(index):
            return proxy.fetch(
                url,
                headers={"User-Agent": f"curl/8.{index}", "Cookie": f"theme={index}"},
            )

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(download, range(8)))
        assert sum(b"x-archivebox-proxy-cache: HIT" in h for h, _ in results) == 7
        original = results[0][1]
        assert gzip.decompress(original).startswith(b"package/")
        assert all(body == original for _, body in results)
        assert proxy.fetch(url, worker=True)[1] == original
        for headers in ({"Range": "bytes=0-9"}, {"Authorization": "Bearer test"}):
            with pytest.raises(AssertionError, match="returned error: 504"):
                proxy.fetch(url, worker=True, headers=headers)

        # An unrelated URL must keep the full header identity.
        metadata = "https://registry.npmjs.org/is-number"
        proxy.fetch(metadata)
        proxy.wait_stored(metadata)
        with pytest.raises(AssertionError, match="returned error: 504"):
            proxy.fetch(metadata, worker=True, headers={"Cookie": "theme=dark"})
    finally:
        proxy.close()


def test_ignore_named_cookie_and_priority_only_in_cache_key(tmp_path):
    rules = tmp_path / "rules.json"
    rules.write_text(
        json.dumps(
            {
                "cache_ignore_headers": ["Priority"],
                "cache_ignore_cookies": ["notion_browser_id"],
                "cache_ignore_cookies_filter": "path:/headers | path:/response-headers",
            }
        )
    )
    proxy = Proxy(
        tmp_path / "cookies",
        "--no-record",
        "--no-replay",
        "--worker-policy",
        "offline",
        "--cache-key-headers",
        "*",
        "--rules",
        str(rules),
    )
    url = "https://httpbingo.org/headers"
    try:
        headers = {
            "Priority": "u=1",
            "Cookie": "theme=dark; notion_browser_id=one; lang=en",
        }
        _, original = proxy.fetch(url, headers=headers)
        proxy.wait_stored(url)
        # Only matching changes. Forward the actual headers to the site.
        echoed = json.loads(original)["headers"]
        assert "notion_browser_id=one" in "; ".join(echoed["Cookie"])
        assert echoed["Priority"] == ["u=1"]
        for cookies in [
            "theme=dark; lang=en",
            "notion_browser_id=two; theme=dark; lang=en",
        ]:
            assert (
                proxy.fetch(url, headers={"Cookie": cookies}, worker=True)[1]
                == original
            )
        for cookies in [
            "theme=light; lang=en",
            "theme=dark; Notion_browser_id=one; lang=en",
            "theme=dark; other_notion_browser_id=one; lang=en",
        ]:
            with pytest.raises(AssertionError, match="returned error: 504"):
                proxy.fetch(url, headers={"Cookie": cookies}, worker=True)
        issue = "https://httpbingo.org/response-headers?" + urlencode(
            {"Set-Cookie": ["notion_browser_id=new", "lang=en"]}, doseq=True
        )
        live, _ = proxy.fetch(issue, headers={"Cookie": "notion_browser_id=old"})
        assert b"set-cookie: notion_browser_id=new" in live
        proxy.wait_stored(issue)
        replayed, _ = proxy.fetch(issue, worker=True)
        assert b"set-cookie: notion_browser_id=" not in replayed
        assert b"set-cookie: lang=en" in replayed
        other = "https://httpbingo.org/get"
        proxy.fetch(other, headers=headers)
        proxy.wait_stored(other)
        with pytest.raises(AssertionError, match="returned error: 504"):
            proxy.fetch(other, worker=True, headers={"Cookie": "theme=dark; lang=en"})
    finally:
        proxy.close()


def test_share_identity_responses_without_replaying_compressed_bytes(tmp_path):
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps({"cache_share_identity_filter": "method:GET"}))
    proxy = Proxy(
        tmp_path / "encoding",
        "--no-record",
        "--no-replay",
        "--worker-policy",
        "offline",
        "--cache-key-headers",
        "range,if-range,accept-encoding",
        "--rules",
        str(rules),
    )
    url = "https://registry.npmjs.org/is-number/-/is-number-7.0.0.tgz"
    try:
        browser = {"Accept-Encoding": "gzip, deflate, br, zstd"}
        wget = {"Accept-Encoding": "identity", "User-Agent": "Wget/1.25.0"}
        _, original = proxy.fetch(url, headers=browser)
        proxy.wait_stored(url)
        assert gzip.decompress(original).startswith(b"package/")
        assert proxy.fetch(url, worker=True, headers=wget)[1] == original
        # A second real tarball exercises the other direction with cold clients
        # racing to fill the same entry, even when wget gets there first.
        other = "https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz"
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(
                pool.map(lambda h: proxy.fetch(other, headers=h), [wget, browser] * 3)
            )
        assert sum(b"x-archivebox-proxy-cache: HIT" in h for h, _ in results) == 5
        assert gzip.decompress(results[0][1]).startswith(b"package/")
        assert all(body == results[0][1] for _, body in results)
        for headers in [
            {"Accept-Encoding": "gzip, identity;q=0"},
            {**wget, "Range": "bytes=0-100"},
        ]:
            with pytest.raises(AssertionError, match="returned error: 504"):
                proxy.fetch(url, worker=True, headers=headers)
        encoded = "https://httpbingo.org/gzip"
        fields, body = proxy.fetch(encoded, headers=browser)
        proxy.wait_stored(encoded)
        assert b"content-encoding: gzip" in fields and gzip.decompress(body)
        with pytest.raises(AssertionError, match="returned error: 504"):
            proxy.fetch(encoded, worker=True, headers=wget)
    finally:
        proxy.close()
