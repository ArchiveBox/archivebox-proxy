<div align="center">

<img src="https://github.com/ArchiveBox/archivebox-proxy/releases/download/v0.1.0/archive.png" width="76" alt="ArchiveBox" />

# ArchiveBox Proxy

<p><strong>Browse once. Archive in the background. Replay from your collection.</strong></p>
<p>HTTPS caching · Automatic captures · HTTP/3 · Archive replay</p>
<p>
  <a href="#installation">Get started</a> ·
  <a href="#configuring-an-https-client">Connect a browser</a> ·
  <a href="#modes">CLI &amp; configuration</a>
</p>

[![Tests](https://github.com/ArchiveBox/archivebox-proxy/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/ArchiveBox/archivebox-proxy/actions/workflows/test.yml)
[![MIT License](https://img.shields.io/badge/license-MIT-334155)](https://github.com/ArchiveBox/archivebox-proxy/blob/main/LICENSE)

</div>

<a href="https://github.com/ArchiveBox/archivebox-proxy/releases/download/v0.1.0/overview.png"><img src="https://github.com/ArchiveBox/archivebox-proxy/releases/download/v0.1.0/overview.png" width="100%" alt="Your browser exchanges traffic with archivebox-proxy, which caches responses, fetches missing resources from the internet, and queues ArchiveBox captures through the same cache." /></a>

## Installation

**Linux & macOS · ARM64 & AMD64 · Python 3.11+**

Install with [uv](https://docs.astral.sh/uv/getting-started/installation/), trust the certificate, and start:

```bash
uv tool install archivebox-proxy
archivebox-proxy --install-ca
archivebox-proxy --socks
```

Already using a Python environment? Install with `uv pip install archivebox-proxy` or `pip install archivebox-proxy` instead.

Look for **ArchiveBox Proxy is ready**, then [connect your browser](#configuring-an-https-client).

Add `--interface tui` to inspect traffic in Proxelar's interactive terminal interface.

**Archive pages as you browse:** [install ArchiveBox and initialize a collection](https://github.com/ArchiveBox/ArchiveBox#quickstart), then select it:

```bash
archivebox-proxy --socks --archivebox ~/archivebox/data
```

For authenticated pages, add `--persona NAME` to use the same saved session as your browser. Captures reuse the proxy cache, and saved snapshots become available for replay.

<details>
<summary><strong>Docker Compose</strong></summary>

[Download this repository](https://github.com/ArchiveBox/archivebox-proxy/archive/refs/heads/main.zip) and run `docker compose up -d --build`. Look for **ArchiveBox Proxy is ready** in `docker compose logs`.

Export its certificate and trust it on your computer:

```bash
docker compose exec -T proxy archivebox-proxy --export-ca > proxelar-ca.pem
archivebox-proxy --install-ca proxelar-ca.pem
```

The included `docker-compose.yml` starts both **ArchiveBox Proxy** and **`archivebox/archivebox:dev`**. Open **[archivebox.localhost:8000](http://archivebox.localhost:8000)** to browse your snapshots. Your collection is saved in **`~/archivebox/data`**; set `ARCHIVEBOX_DATA` to use another location.

</details>

## Configuring an HTTPS Client

On macOS, open **System Settings → Wi-Fi → Details → Proxies**. Enable **SOCKS proxy**, enter **127.0.0.1**, port **8080**, and click **OK**. Chrome uses these settings automatically.

![macOS SOCKS proxy setup with server 127.0.0.1 and port 8080](https://github.com/ArchiveBox/archivebox-proxy/releases/download/v0.1.0/macos-socks-proxy.jpg)

Browse normally. With `--archivebox`, your visits also become ArchiveBox snapshots.

| Connect using | Setup |
| --- | --- |
| HTTP/HTTPS | Start with `--http`; set both browser proxy fields to `127.0.0.1:8080` |
| SOCKS5 | Start with `--socks`; use `127.0.0.1:8080` and enable proxy DNS in your browser |
| WireGuard | Start with `--wireguard`; import the generated configuration shown at startup into [WireGuard](https://www.wireguard.com/install/) |

For another device or a Wi-Fi hotspot, use this computer's LAN address, e.g. `--bind 192.168.1.189`. Export the certificate with `--export-ca proxelar-ca.pem` and trust it on the other computer with `archivebox-proxy --install-ca proxelar-ca.pem`. For WireGuard, also set `--wireguard-endpoint 192.168.1.189:8080`.

ArchiveBox's capture tools receive their proxy and certificate settings automatically.

## Caching CI downloads

Keep dependency downloads on a persistent disk and reuse them across jobs:

```bash
archivebox-proxy --http --bind 0.0.0.0 --port 8080 \
  --data /mnt/scratch/archivebox-proxy --no-record --no-replay \
  --cache-gb 100 --body-limit 1073741824 --cache-ttl 259200 \
  --cache-key-headers '*'
```

Responses are cached regardless of upstream cache directives, including API responses and the signed downloads they reference. `--cache-key-headers '*'` separates responses by request headers, including cookies and authorization. Captures and cached bodies use the `--data` disk; `--cache-gb` controls its size. The optional `--cache-respect-headers` mode is useful when debugging origin cache behavior.

Pass `--rules rules.json` to load [Proxelar routing rules](https://github.com/emanuele-em/proxelar/blob/main/docs/src/guides/rules-and-api.md) on both listeners. The optional `cache_filter` in the same file selects responses to store and reuse, including existing entries. For example, this caches only successful downloads and redirects from PyPI’s package directory and keeps the usual behavior elsewhere.

```json
{
  "cache_filter": "!url_prefix:https://files.pythonhosted.org/packages/ | status:2xx | status:3xx"
}
```

Export the public CA with `archivebox-proxy --data /mnt/scratch/archivebox-proxy --export-ca > proxy-ca.pem`, copy it to your runners, and add it to their trusted certificates. Configure each job with your proxy's private-network address:

```bash
export HTTP_PROXY=http://proxy.internal:8080 HTTPS_PROXY=http://proxy.internal:8080
export NO_PROXY=localhost,127.0.0.1,::1
curl --cacert proxy-ca.pem https://pypi.org/simple/uv/
```

Use `--policy record` for a fresh warmup of complete test flows, then `--policy offline` to replay them without upstream requests. The default `auto` policy reuses cached responses and fetches missing ones. `--worker-policy offline` keeps the main listener online and uses port 8082 for offline tests. Check either listener with `curl --noproxy '' --cacert proxy-ca.pem https://archivebox-proxy.localhost/health`.

![Live CI downloads through archivebox-proxy on ugNAS in Proxelar's TUI](assets/screenshots/ci-tui.png)

## Modes

One command selects how clients connect:

| Command | Transport |
| --- | --- |
| `archivebox-proxy --http` | HTTP/HTTPS proxy; default |
| `archivebox-proxy --socks` | SOCKS5 |
| `archivebox-proxy --wireguard` | WireGuard tunnel |
| `archivebox-proxy --reverse --target https://news.ycombinator.com` | Reverse proxy |
| `archivebox-proxy --dns` | DNS proxy |
| `archivebox-proxy --udp --target 1.1.1.1:53` | UDP forwarding |

HTTP/3 capture and replay are available in reverse mode with an `http3://` target. WebSocket connections are supported.

**Turn recording, caching, and archive replay on or off:**

| Setting | CLI | Environment |
| --- | --- | --- |
| Automatically archive page visits | `--record` / `--no-record` | `PROXY_RECORD=true` / `false` |
| Proxy response cache | `--cache` / `--no-cache` | `PROXY_CACHE=true` / `false` |
| Replay from the ArchiveBox collection | `--replay` / `--no-replay` | `PROXY_REPLAY=true` / `false` |

All three are enabled by default. Select a collection with `--archivebox PATH` for capture and replay, or `--archive PATH` for replay only.

<details>
<summary><strong>Cache settings and advanced options</strong></summary>

| Option | Default |
| --- | --- |
| `--policy auto` | Fresh cache → ArchiveBox archive → upstream |
| `--policy record` | Upstream; replace matching cache entries |
| `--policy replay` | Cache, including expired entries → archive → upstream |
| `--policy offline` | Cache, including expired entries → archive → HTTP 504 on a miss |
| `--cache-gb 50` | 50 GiB disk budget, least-recently-used eviction |
| `--body-limit 67108864` | 64 MiB per response; inspect up to 64 KiB of uploads |
| `--data PATH` | Your user's application data directory |
| `--port 8080` | Browser listener |
| `--worker-port 8082` | Capture listener |

Cached responses are reused for **at least 24 hours**. Sites can allow longer reuse. Use `--policy record` to fetch fresh responses, or `--no-cache` to turn caching off.

Options also accept `PROXY_` environment variables: `--data` → `PROXY_DATA`, `--port` → `PROXY_PORT`, and `--archivebox-dir` → `PROXY_ARCHIVEBOX_DIR`. CLI flags take precedence. Run `archivebox-proxy --help` for all options.

Use `--hook` to run your own command when you visit a page. See `archivebox-proxy --help` for its arguments.

</details>

[MIT](https://github.com/ArchiveBox/archivebox-proxy/blob/main/LICENSE). Powered by [Proxelar](https://github.com/emanuele-em/proxelar) and [ArchiveBox](https://github.com/ArchiveBox/ArchiveBox).
