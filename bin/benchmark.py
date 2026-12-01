#!/usr/bin/env python3
"""Compare real HTTP cache behavior and transfer cost through a running proxy."""

import argparse
import concurrent.futures
import hashlib
import json
import subprocess
import time
import urllib.request
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--proxy", required=True)
    parser.add_argument("--ca", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--run-id",
        default=str(time.time_ns()),
        help="Use the same value for both proxies in a comparison",
    )
    parser.add_argument("--container", help="Docker container whose CPU use to measure")
    parser.add_argument(
        "--large-url", help="Optional large immutable download to verify"
    )
    parser.add_argument("--large-sha256", help="Expected SHA-256 of --large-url")
    args = parser.parse_args()
    if bool(args.large_url) != bool(args.large_sha256):
        parser.error("--large-url and --large-sha256 must be supplied together")
    args.output.mkdir(parents=True, exist_ok=True)
    results = {"proxy": args.proxy, "phases": {}, "checks": {}}
    if args.container:
        info = json.loads(
            subprocess.check_output(["docker", "inspect", args.container])
        )[0]
        results["container"] = {
            "image": info["Image"],
            "cpus": info["HostConfig"]["NanoCpus"] / 1e9,
            "memory": info["HostConfig"]["Memory"],
        }

    def cpu():
        if not args.container:
            return None
        pid = subprocess.check_output(
            ["docker", "inspect", "-f", "{{.State.Pid}}", args.container], text=True
        ).strip()
        group = Path(f"/proc/{pid}/cgroup").read_text().strip().split("::", 1)[1]
        values = dict(
            line.split()
            for line in (Path("/sys/fs/cgroup") / group.lstrip("/") / "cpu.stat")
            .read_text()
            .splitlines()
        )
        return int(values["usage_usec"]) / 1e6

    def digest(path):
        with path.open("rb") as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()

    def fetch(name, url, *extra, timeout=30):
        target = args.output / name
        response = subprocess.run(
            [
                "curl",
                "--disable",
                "--silent",
                "--show-error",
                "--fail-with-body",
                "--noproxy",
                "",
                "--proxy",
                args.proxy,
                "--cacert",
                args.ca,
                "--max-time",
                str(timeout),
                "--dump-header",
                str(target) + ".headers",
                "--output",
                str(target),
                "--write-out",
                "%{json}",
                *extra,
                url,
            ],
            check=False,
            capture_output=True,
            text=True,
        )
        data = json.loads(response.stdout) if response.stdout else {}
        fields = {}
        if Path(str(target) + ".headers").exists():
            for line in Path(str(target) + ".headers").read_text().splitlines():
                if ":" in line:
                    key, value = line.split(":", 1)
                    fields[key.lower()] = value.strip()
        exists = target.exists()
        return {
            "name": name,
            "exit": response.returncode,
            "status": data.get("http_code"),
            "seconds": data.get("time_total"),
            "bytes": target.stat().st_size if exists else 0,
            "cache": fields.get(
                "x-ci-cache", fields.get("x-archivebox-proxy-cache", "")
            ),
            "error": response.stderr,
        }

    def phase(name, calls, workers):
        before = cpu()
        started = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            rows = list(pool.map(lambda call: fetch(*call[0], **call[1]), calls))
        after = cpu()
        results["phases"][name] = {
            "seconds": time.monotonic() - started,
            "cpu_seconds": after - before if before is not None else None,
            "requests": rows,
        }
        # Verify every output after the timed network phase. Concurrent hashing
        # otherwise competes with a local proxy and distorts its CPU/latency data.
        for row in rows:
            target = args.output / row["name"]
            row["sha256"] = (
                digest(target) if target.exists() else hashlib.sha256(b"").hexdigest()
            )
        (args.output / "results.json").write_text(json.dumps(results, indent=2))
        print(
            name,
            json.dumps(
                {
                    "seconds": results["phases"][name]["seconds"],
                    "cpu_seconds": results["phases"][name]["cpu_seconds"],
                    "failed": sum(row["exit"] != 0 for row in rows),
                    "hits": sum(row["cache"] == "HIT" for row in rows),
                }
            ),
            flush=True,
        )
        return rows

    # Each run gets a real cold origin URL without deleting anybody's cache.
    url = f"https://httpbingo.org/post?archivebox-proxy-benchmark={args.run_id}"
    original = ("--data", "body=one", "--header", "Cookie: benchmark=original")
    rows = phase(
        "post-cold", [((f"post-{i}", url, *original), {}) for i in range(20)], 20
    )
    results["checks"]["coalesced"] = sum(row["cache"] == "HIT" for row in rows) == 19
    phase(
        "identity",
        [
            (
                (
                    "changed-cookie",
                    url,
                    "--data",
                    "body=one",
                    "--header",
                    "Cookie: benchmark=other",
                ),
                {},
            )
        ],
        1,
    )
    changed = json.loads((args.output / "changed-cookie").read_bytes())
    results["checks"]["cookie_isolated"] = changed["headers"].get("Cookie") == [
        "benchmark=other"
    ]
    phase(
        "body",
        [
            (
                (
                    "changed-body",
                    url,
                    "--data",
                    "body=two",
                    "--header",
                    "Cookie: benchmark=original",
                ),
                {},
            )
        ],
        1,
    )
    results["checks"]["body_isolated"] = json.loads(
        (args.output / "changed-body").read_bytes()
    )["form"]["body"] == ["two"]

    # Select an immutable real wheel and verify every replay against PyPI's hash.
    with urllib.request.urlopen(
        "https://pypi.org/pypi/pydantic_core/2.41.5/json"
    ) as response:
        metadata = json.load(response)
    wheel = next(
        item
        for item in metadata["urls"]
        if "cp313-cp313-manylinux_2_17_x86_64" in item["filename"]
    )
    wheel["url"] += f"?archivebox-proxy-benchmark={args.run_id}"
    phase("wheel-cold", [(("wheel-cold", wheel["url"]), {})], 1)
    # A completed client transfer can precede the cache commit. Observe an actual
    # HIT before timing warmed transfers, bounded by the normal request deadline.
    for attempt in range(30):
        probe = fetch("wheel-ready", wheel["url"])
        if probe["cache"] == "HIT":
            break
        time.sleep(0.1)
    else:
        raise AssertionError("wheel never became replayable")
    rows = phase(
        "wheel-warm", [((f"wheel-{i}", wheel["url"]), {}) for i in range(128)], 32
    )
    results["checks"]["wheel_hashes"] = all(
        row["sha256"] == wheel["digests"]["sha256"] and row["cache"] == "HIT"
        for row in rows
    )
    indexes = phase(
        "indexes",
        [
            (
                (
                    f"index-{i}",
                    "https://pypi.org/simple/atomicwrites/",
                    "--header",
                    "Accept: application/vnd.pypi.simple.v1+json",
                ),
                {"timeout": 5},
            )
            for i in range(128)
        ],
        128,
    )
    results["checks"]["indexes_live"] = all(
        row["exit"] == 0
        and row["cache"] != "HIT"
        and json.loads((args.output / row["name"]).read_bytes())["name"]
        == "atomicwrites"
        for row in indexes
    )
    if args.large_url:
        separator = "&" if "?" in args.large_url else "?"
        large_url = (
            args.large_url + separator + "archivebox-proxy-benchmark=" + args.run_id
        )
        rows = phase("large-cold", [(("large-cold", large_url), {})], 1)
        results["checks"]["large_cold_hash"] = rows[0]["sha256"] == args.large_sha256
        for attempt in range(30):
            probe = fetch("large-ready", large_url)
            if probe["cache"] == "HIT":
                break
            time.sleep(0.1)
        else:
            raise AssertionError("large download never became replayable")
        rows = phase(
            "large-warm", [((f"large-{i}", large_url), {}) for i in range(8)], 4
        )
        results["checks"]["large_warm_hashes"] = all(
            row["sha256"] == args.large_sha256 and row["cache"] == "HIT" for row in rows
        )
    results["checks"]["http_success"] = all(
        row["exit"] == 0
        for item in results["phases"].values()
        for row in item["requests"]
    )
    (args.output / "results.json").write_text(json.dumps(results, indent=2))
    print(json.dumps(results["checks"], indent=2))
    return 0 if all(results["checks"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
