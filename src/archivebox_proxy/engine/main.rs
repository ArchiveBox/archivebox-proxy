//! Proxelar owns every network protocol and certificate operation. The controller
//! decides replay at request interception and commits complete capture events.
mod cache;

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use clap::Parser;
use futures_util::StreamExt;
use proxelar_proto::{BodyFrame, ErrorKind, ProtocolError, ProxyBody};
use proxyapi::{
    DnsConfig, InterceptConfig, InterceptDecision, Proxy, ProxyConfig, ProxyEvent, ProxyMode,
    UpstreamTlsConfig, WireGuardConfig,
};
use proxyapi_models::{ProxiedRequest, ProxiedResponse};
use std::{net::SocketAddr, path::PathBuf, sync::Arc};
use tokio::{sync::mpsc, task::JoinSet};

#[derive(Parser)]
struct Args {
    #[arg(long, required_unless_present = "init_ca")]
    backend: Option<String>,
    #[arg(long, required_unless_present = "init_ca")]
    backend_socket: Option<PathBuf>,
    #[arg(long)]
    ca_dir: PathBuf,
    #[arg(long, required_unless_present = "init_ca")]
    data: Option<PathBuf>,
    #[arg(long, conflicts_with_all = ["backend", "bind", "mode", "target", "worker", "wireguard_endpoint", "dns_upstream", "body_limit"])]
    init_ca: bool,
    #[arg(long, default_value = "127.0.0.1:8080")]
    bind: SocketAddr,
    #[arg(long, default_value = "forward")]
    mode: String,
    #[arg(long)]
    target: Option<String>,
    #[arg(long)]
    worker: bool,
    #[arg(long)]
    wireguard_endpoint: Option<String>,
    #[arg(long, default_value = "1.1.1.1:53")]
    dns_upstream: SocketAddr,
    #[arg(long, default_value_t = 67108864)]
    body_limit: usize,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .without_time()
        .with_target(false)
        .with_ansi(false)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    let args = Args::parse();
    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| anyhow::anyhow!("TLS provider already configured"))?;
    proxyapi::ca::Ssl::load_or_generate(&args.ca_dir)?;
    if args.init_ca {
        // Trust setup uses Proxelar's existing CA without opening listeners or
        // contacting the controller. Reusing it preserves already trusted keys.
        println!("{}", args.ca_dir.join("proxelar-ca.pem").display());
        return Ok(());
    }
    let backend = args.backend.context("--backend required")?;
    let token = std::env::var("ARCHIVEBOX_PROXY_BACKEND_TOKEN")?;
    let socket = args.backend_socket.context("--backend-socket required")?;
    // Reuse controller-approved metadata briefly without serializing every HIT
    // through Python/SQLite. Bodies still open and stream from disk each time.
    let data = args.data.context("--data required")?;
    let cache = Arc::new(cache::Cache::new(&data));
    let client = reqwest::Client::builder()
        .unix_socket(socket)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        // A streamed download may legitimately last longer than two minutes.
        // Bound stalled reads, not the lifetime of a transfer making progress.
        .read_timeout(std::time::Duration::from_secs(120))
        .build()?;
    let intercept = InterceptConfig::new();
    // Enable before binding: no requests can escape the replay policy at startup.
    intercept.set_enabled(true);
    let (events_tx, mut events_rx) = mpsc::channel(1024);
    let dns = DnsConfig::new(args.dns_upstream);
    let mode = match args.mode.as_str() {
        "forward" => ProxyMode::Forward,
        "socks5" => ProxyMode::Socks5,
        "dns" => ProxyMode::Dns { config: dns },
        "wireguard" => {
            let endpoint = args
                .wireguard_endpoint
                .as_deref()
                .context("--wireguard-endpoint required")?;
            let (config, _) = WireGuardConfig::load_or_generate(&args.ca_dir, endpoint, dns)?;
            ProxyMode::WireGuard { config }
        }
        "reverse" => ProxyMode::Reverse {
            target: args.target.context("--target required")?.parse()?,
        },
        "udp" => ProxyMode::Udp {
            target: args.target.context("--target required")?.parse()?,
        },
        _ => bail!("unknown proxy mode"),
    };
    let proxy = Proxy::new(ProxyConfig {
        addr: args.bind,
        mode,
        event_tx: events_tx,
        ca_dir: args.ca_dir,
        upstream_tls: UpstreamTlsConfig::default(),
        intercept: Some(intercept.clone()),
        body_capture_limit: Some(args.body_limit),
        body_capture_directory: Some(data),
        replay_rx: None,
    });
    let mut jobs = JoinSet::new();
    jobs.spawn(async move {
        proxy
            .start(std::future::pending::<()>())
            .await
            .map_err(anyhow::Error::from)
    });
    let mut handlers = JoinSet::new();
    let mut lookups = JoinSet::new();
    let mut stats = tokio::time::interval(std::time::Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = stats.tick(), if handlers.len() < 128 => {
                let hits = cache.take_hits();
                if hits > 0 {
                    let client = client.clone();
                    let url = format!("{backend}/event");
                    let token = token.clone();
                    // Counters tolerate a short delay. One small update replaces
                    // a Python log record and synchronization for every warm HIT.
                    handlers.spawn(async move {
                        let result = client.post(url).bearer_auth(token)
                            .json(&serde_json::json!({"hit": hits})).send().await;
                        if let Err(error) = result.and_then(|response| response.error_for_status()) {
                            tracing::warn!(%error, "Cache counter update failed");
                        }
                        Ok::<_, anyhow::Error>(())
                    });
                }
            },
            ended = jobs.join_next() => { ended.context("proxy stopped")???; break; },
            completed = handlers.join_next(), if !handlers.is_empty() => { completed.unwrap()??; },
            completed = lookups.join_next(), if !lookups.is_empty() => { completed.unwrap()??; },
            event = events_rx.recv() => {
                let event = event.context("Proxelar event channel closed")?;
                let client = client.clone();
                let url = backend.clone();
                let token = token.clone();
                let intercept = intercept.clone();
                let cache = cache.clone();
                // Cache-miss followers wait for RequestComplete to publish their
                // leader. They must not occupy its bounded persistence workers.
                // Reject excess lookups without blocking completion admission.
                if let ProxyEvent::RequestIntercepted { id, .. } = &event {
                    if lookups.len() >= 4096 {
                        let _ = intercept.resolve(*id, InterceptDecision::Block {
                            status: 503, body: bytes::Bytes::from_static(b"Proxy busy"),
                        });
                    } else {
                        lookups.spawn(async move { dispatch(event, client, url, token, intercept, args.worker, cache).await });
                    }
                } else {
                    if handlers.len() >= 128 { handlers.join_next().await.unwrap()??; }
                    handlers.spawn(async move { dispatch(event, client, url, token, intercept, args.worker, cache).await });
                }
            }
        }
    }
    // Close admission before cancelling listeners, then persist the events they
    // already emitted. Otherwise a normal Ctrl-C loses completed captures still
    // waiting in the bounded channel even though their clients received bytes.
    events_rx.close();
    jobs.abort_all();
    lookups.abort_all();
    while lookups.join_next().await.is_some() {}
    while jobs.join_next().await.is_some() {}
    while let Some(event) = events_rx.recv().await {
        if let ProxyEvent::RequestIntercepted { id, .. } = event {
            let _ = intercept.resolve(
                id,
                InterceptDecision::Block {
                    status: 503,
                    body: bytes::Bytes::from_static(b"Proxy shutting down"),
                },
            );
            continue;
        }
        if handlers.len() >= 128 {
            handlers.join_next().await.unwrap()??;
        }
        handlers.spawn(dispatch(
            event,
            client.clone(),
            backend.clone(),
            token.clone(),
            intercept.clone(),
            args.worker,
            cache.clone(),
        ));
    }
    while let Some(done) = handlers.join_next().await {
        done??;
    }
    Ok(())
}

async fn dispatch(
    event: ProxyEvent,
    client: reqwest::Client,
    backend: String,
    token: String,
    intercept: Arc<InterceptConfig>,
    worker: bool,
    cache: Arc<cache::Cache>,
) -> Result<()> {
    let lookup = matches!(&event, ProxyEvent::RequestIntercepted { .. });
    let request_id = match &event {
        ProxyEvent::RequestIntercepted { id, .. } | ProxyEvent::RequestComplete { id, .. } => {
            Some(*id)
        }
        _ => None,
    };
    if let Err(error) = dispatch_event(
        event,
        client,
        backend,
        token,
        intercept.clone(),
        worker,
        cache,
    )
    .await
    {
        // Controller transport failures belong to this request, not to the
        // listener. In particular, forwarding after a failed lookup would evade
        // offline policy. Keep the full cause chain in logs without exposing
        // internal paths or credentials in the synthetic client response.
        tracing::error!(
            ?request_id,
            error = %format!("{error:#}"),
            "Controller {} failed",
            if lookup { "lookup" } else { "event delivery" },
        );
        if lookup {
            let _ = intercept.resolve(
                request_id.expect("intercepted request has an id"),
                InterceptDecision::Block {
                    status: 503,
                    body: bytes::Bytes::from_static(b"Controller unavailable"),
                },
            );
        }
    }
    Ok(())
}

async fn dispatch_event(
    event: ProxyEvent,
    client: reqwest::Client,
    backend: String,
    token: String,
    intercept: Arc<InterceptConfig>,
    worker: bool,
    cache: Arc<cache::Cache>,
) -> Result<()> {
    match event {
        ProxyEvent::RequestIntercepted { id, request } => {
            if let Some(replay) = cache.get(&request).await {
                // Thousands of small responses need thousands of small buffers.
                // Large downloads still use fixed-size chunks with backpressure.
                let stream = tokio_util::io::ReaderStream::with_capacity(
                    tokio::fs::File::from_std(replay.file),
                    replay.size.clamp(1, 64 * 1024) as usize,
                )
                .map(|chunk| {
                    chunk
                        .map(BodyFrame::Data)
                        .map_err(|error| ProtocolError::new(ErrorKind::Io, error.to_string()))
                });
                let body = ProxyBody::new(stream)
                    .with_trailer_hint(false)
                    .with_exact_length(replay.size);
                tracing::debug!(
                    "HIT {} {} {} {}",
                    if worker { "worker" } else { "visitor" },
                    id,
                    request.method(),
                    request.uri()
                );
                let _ = intercept.resolve(
                    id,
                    InterceptDecision::RespondStream {
                        status: replay.status,
                        headers: replay.headers,
                        body,
                    },
                );
                return Ok(());
            }
            let mut reply = client
                .post(format!("{backend}/lookup"))
                .bearer_auth(&token)
                .json(&serde_json::json!({"id": id, "request": request_json(&request)?, "worker": worker}))
                .send()
                .await?
                .error_for_status()?;
            let decision = if reply
                .headers()
                .get("x-archivebox-proxy-cache")
                .and_then(|value| value.to_str().ok())
                == Some("HIT")
            {
                // Metadata and file bytes share this authenticated response, so
                // replay needs neither a second RPC nor a pathname vulnerable
                // to eviction. Preserve the first body chunk's tail: the JSON
                // line can end anywhere, including inside a combined read.
                let response = async {
                    let total = reply.content_length();
                    let mut metadata = Vec::new();
                    let remainder = loop {
                        let chunk = reply.chunk().await?.context("Missing replay metadata")?;
                        let newline = chunk.iter().position(|byte| *byte == b'\n');
                        let count = newline.unwrap_or(chunk.len());
                        // Origin HTTP headers already have a bounded parser
                        // budget. Allow their base64 representation generously
                        // while rejecting a missing delimiter without buffering
                        // an arbitrarily large response body into metadata.
                        if metadata.len() + count > 1024 * 1024 {
                            bail!("Replay metadata exceeds 1 MiB");
                        }
                        metadata.extend_from_slice(&chunk[..count]);
                        if let Some(newline) = newline {
                            break chunk.slice(newline + 1..);
                        }
                    };
                    let answer: serde_json::Value = serde_json::from_slice(&metadata)?;
                    let length: u64 = serde_json::from_value(answer["size"].clone())?;
                    if total != Some(metadata.len() as u64 + 1 + length) {
                        bail!("Replay body length does not match metadata");
                    }
                    cache.remember(&request, &answer);
                    // Original status and duplicate/opaque header bytes travel
                    // in metadata, independent of local HTTP serialization.
                    // Chaining Bytes slices keeps body transfer zero-copy here.
                    let stream = futures_util::stream::iter(
                        (!remainder.is_empty()).then_some(Ok(remainder)),
                    )
                    .chain(reply.bytes_stream())
                    .map(|chunk| {
                        chunk
                            .map(BodyFrame::Data)
                            .map_err(|error| ProtocolError::new(ErrorKind::Io, error.to_string()))
                    });
                    let body = ProxyBody::new(stream)
                        .with_trailer_hint(false)
                        .with_exact_length(length);
                    Ok::<_, anyhow::Error>(InterceptDecision::RespondStream {
                        status: serde_json::from_value(answer["status"].clone())?,
                        headers: serde_json::from_value(answer["headers"].clone())?,
                        body,
                    })
                }
                .await;
                match response {
                    Ok(decision) => decision,
                    Err(error) => {
                        // Failed local replay affects this request only. Never
                        // forward it behind an offline policy, and keep
                        // unrelated browser traffic running.
                        tracing::warn!(request_id = id, %error, "Local replay failed");
                        InterceptDecision::Block {
                            status: 504,
                            body: bytes::Bytes::from_static(b"Archive replay unavailable"),
                        }
                    }
                }
            } else {
                let answer: serde_json::Value = reply.json().await?;
                if answer["health"].as_bool().unwrap_or(false) {
                    InterceptDecision::Respond {
                        status: 200,
                        headers: serde_json::from_value(serde_json::json!([
                            {"name": "Content-Type", "value": "application/json"}
                        ]))?,
                        body: bytes::Bytes::from_static(b"{\"status\":\"ok\"}\n"),
                    }
                } else if answer["block"].as_bool().unwrap_or(false) {
                    InterceptDecision::Block {
                        status: serde_json::from_value(answer["status"].clone()).unwrap_or(504),
                        body: bytes::Bytes::copy_from_slice(
                            answer["error"]
                                .as_str()
                                .unwrap_or("Archive replay miss")
                                .as_bytes(),
                        ),
                    }
                } else {
                    InterceptDecision::Forward
                }
            };
            // Browsers can cancel an HTTP/2 or QUIC stream during lookup. The
            // oneshot receiver then disappears and resolve returns false: only
            // this response is discarded. The dispatch boundary isolates failed
            // controller requests without permitting them to reach an origin.
            let forwarding = matches!(&decision, InterceptDecision::Forward);
            if !intercept.resolve(id, decision) && forwarding {
                // A cancellation event can arrive before the controller claims
                // this fill. Resolve failure is observed after /lookup returns,
                // so release the same owner again now that its claim exists.
                // Owner checks make a late duplicate harmless to replacements.
                let response = ProxiedResponse::new_with_body_metadata(
                    reqwest::StatusCode::BAD_GATEWAY,
                    request.version(),
                    proxyapi_models::HeaderBlock::new(),
                    bytes::Bytes::new(),
                    proxyapi_models::BodyMetadata {
                        truncated: true,
                        total_seen: 0,
                    },
                    request.time(),
                );
                client
                    .post(format!("{backend}/event"))
                    .bearer_auth(&token)
                    .header("X-ArchiveBox-Proxy-Worker", worker.to_string())
                    .json(&serde_json::json!({"RequestComplete": {
                        "id": id,
                        "request": request_json(&request)?,
                        "response": response_json(&response)?,
                        "cancelled": true,
                    }}))
                    .send()
                    .await?
                    .error_for_status()?;
            }
        }
        other => {
            let mut response_body = None;
            let event = match other {
                ProxyEvent::RequestComplete {
                    id,
                    request,
                    response,
                    body_file,
                    cancelled,
                } => {
                    // Replay is already persisted. The controller discards these
                    // events, so encoding the entire cached body as base64 and
                    // posting it back only repeats CPU, memory and socket work.
                    if response
                        .headers()
                        .get("x-archivebox-proxy-cache")
                        .is_some_and(|value| value == b"HIT")
                    {
                        return Ok(());
                    }
                    response_body = Some(if let Some(file) = body_file {
                        let size = file.metadata()?.len();
                        let mut file = tokio::fs::File::from_std(file.try_clone()?);
                        tokio::io::AsyncSeekExt::rewind(&mut file).await?;
                        let stream = tokio_util::io::ReaderStream::with_capacity(file, 128 * 1024);
                        (reqwest::Body::wrap_stream(stream), size)
                    } else {
                        (
                            reqwest::Body::from(response.body().clone()),
                            response.body().len() as u64,
                        )
                    });
                    serde_json::json!({"RequestComplete": {
                        "id": id,
                        "request": request_json(&request)?,
                        "response": response_json(&response)?,
                        "cancelled": cancelled,
                    }})
                }
                event => serde_json::to_value(event)?,
            };
            let request = client
                .post(format!("{backend}/event"))
                .bearer_auth(token)
                // This local authenticated header identifies the listener while
                // preserving Proxelar's native event representation on disk.
                .header("X-ArchiveBox-Proxy-Worker", worker.to_string());
            // Raw multipart streams the disk-backed capture without expanding
            // it to base64 or building a second full JSON serialization buffer.
            let request = if let Some((body, size)) = response_body {
                request.multipart(
                    reqwest::multipart::Form::new()
                        .text("event", serde_json::to_string(&event)?)
                        .part(
                            "response",
                            reqwest::multipart::Part::stream_with_length(body, size),
                        ),
                )
            } else {
                request.json(&event)
            };
            request.send().await?.error_for_status()?;
        }
    }
    Ok(())
}

fn request_json(request: &ProxiedRequest) -> Result<serde_json::Value> {
    // Preserve Proxelar's native metadata serialization, but do not first turn
    // every captured byte into a JSON number. Two 64 MiB bodies otherwise produce
    // an oversized controller request and gigabytes of temporary Value objects.
    let metadata = ProxiedRequest::new_with_body_metadata(
        request.method().clone(),
        request.uri().clone(),
        request.version(),
        request.headers().clone(),
        bytes::Bytes::new(),
        request.body_metadata(),
        request.time(),
    );
    let mut value = serde_json::to_value(metadata)?;
    value["body"] = STANDARD.encode(request.body()).into();
    Ok(value)
}

fn response_json(response: &ProxiedResponse) -> Result<serde_json::Value> {
    let metadata = ProxiedResponse::new_with_body_metadata(
        response.status(),
        response.version(),
        response.headers().clone(),
        bytes::Bytes::new(),
        response.body_metadata(),
        response.time(),
    );
    Ok(serde_json::to_value(metadata)?)
}
