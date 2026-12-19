//! Cache policy runs inside Proxelar's interception future; bodies never cross an RPC.
use crate::{
    archive::Archive,
    cache::{self, Cache, Payload, Replay},
    cli::Args,
    hooks,
};
use anyhow::Result;
use bytes::Bytes;
use futures_util::StreamExt;
use proxyapi::{BodyFrame, InterceptDecision, ProxyBody, ProxyEvent};
use proxyapi_models::{BodyMetadata, HeaderBlock, HeaderField, ProxiedRequest, ProxiedResponse};
use std::{
    borrow::Cow,
    collections::HashMap,
    io::Seek,
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Copy, PartialEq)]
enum Outcome {
    Pending,
    Done,
    Cancelled,
    Block(u16),
}
struct Pending {
    owner: (bool, u64),
    started: Instant,
    result: watch::Sender<Outcome>,
}

pub struct Runtime {
    pub cache: Arc<Cache>,
    pub archive: Arc<Archive>,
    pub args: Arc<Args>,
    pub stop: CancellationToken,
    pending: Mutex<HashMap<String, Pending>>,
    lookups: Semaphore,
    log: Mutex<()>,
    hits: AtomicU64,
    misses: AtomicU64,
}

fn log_target<'a>(uri: &http::Uri, target: &'a str) -> Cow<'a, str> {
    // A signed query is a credential even when the request has no Authorization
    // header. Keep it out of the persistent proxy request log.
    let authority = uri.authority().map(http::uri::Authority::as_str);
    if let Some((_, host)) = authority.and_then(|value| value.rsplit_once('@')) {
        return Cow::Owned(match uri.scheme_str() {
            Some(scheme) => format!("{scheme}://{host}{}", uri.path()),
            None => format!("{host}{}", uri.path()),
        });
    }
    if uri.query().is_some() {
        let host = uri
            .host()
            .unwrap_or_default()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if matches!(
            host.as_str(),
            "api.github.com"
                | "uploads.github.com"
                | "release-assets.githubusercontent.com"
                | "pkg-containers.githubusercontent.com"
        ) || host.ends_with(".actions.githubusercontent.com")
            || host.ends_with(".blob.core.windows.net")
        {
            return Cow::Borrowed(target.split_once('?').map_or(target, |(path, _)| path));
        }
    }
    Cow::Borrowed(target)
}

impl Runtime {
    pub fn new(
        cache: Arc<Cache>,
        archive: Arc<Archive>,
        args: Arc<Args>,
        stop: CancellationToken,
    ) -> Self {
        Self {
            cache,
            archive,
            args,
            stop,
            pending: Mutex::new(HashMap::new()),
            lookups: Semaphore::new(4096),
            log: Mutex::new(()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    fn policy(&self, worker: bool) -> &str {
        if worker {
            &self.args.worker_policy
        } else {
            &self.args.policy
        }
    }

    fn excluded(&self, request: &ProxiedRequest) -> bool {
        self.args
            .cache_exclude
            .as_ref()
            .is_some_and(|regex| regex.is_match(&request.uri().to_string()))
    }

    fn skips_lookup(&self, request: &ProxiedRequest) -> bool {
        request.method() == "CONNECT"
            || request
                .headers()
                .get("upgrade")
                .is_some_and(|v| v.eq_ignore_ascii_case(b"websocket"))
            || request.body_metadata().truncated
            || self.excluded(request)
    }

    fn cache_matches(
        &self,
        request: &ProxiedRequest,
        status: u16,
        fields: &[(String, String)],
        size: u64,
    ) -> Result<bool> {
        // A chained proxy can report a transport failure in a complete HTTP
        // response. Replaying that error would hide recovery of the origin.
        if self.args.upstream_proxy.is_some()
            && fields.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("x-proxelar-proxy-error")
                    || (name.eq_ignore_ascii_case("x-archivebox-proxy-cache") && value == "ERROR")
            })
        {
            return Ok(false);
        }
        let Some(filter) = &self.args.cache_filter else {
            return Ok(true);
        };
        // Evaluate the headers a replay would send on both write and read. A
        // rule change then takes effect for existing rows without purging the
        // cache or reading their bodies. The parser permits only these fields.
        let fields = cache::response_headers(fields, size, request.method().as_str(), status);
        let response = ProxiedResponse::new_with_body_metadata(
            http::StatusCode::from_u16(status)?,
            request.version(),
            header_block(&fields)?,
            Bytes::new(),
            BodyMetadata {
                total_seen: size.try_into()?,
                truncated: size != 0,
            },
            request.time(),
        );
        Ok(filter.matches(request, Some(&response), false))
    }

    fn cache_key_headers(&self, request: &ProxiedRequest) -> &str {
        // Public files can share one download across browsers. Keep all headers
        // outside the selected requests so personalized pages remain separate.
        if let Some(filter) = &self.args.cache_key_headers_filter
            && !filter.matches(request, None, false)
        {
            return "*";
        }
        &self.args.cache_key_headers
    }

    fn ignored_cookies(&self, request: &ProxiedRequest) -> &[String] {
        if self
            .args
            .cache_ignore_cookies_filter
            .as_ref()
            .is_some_and(|f| !f.matches(request, None, false))
        {
            return &[];
        }
        &self.args.cache_ignore_cookies
    }

    fn cache_keys(&self, request: &ProxiedRequest) -> cache::CacheKeys {
        cache::cache_keys(
            request,
            self.cache_key_headers(request),
            self.respects_cache_headers(request),
            &self.args.cache_ignore_headers,
            self.ignored_cookies(request),
            self.args
                .cache_share_identity_filter
                .as_ref()
                .is_some_and(|f| f.matches(request, None, false)),
        )
    }

    fn respects_cache_headers(&self, request: &ProxiedRequest) -> bool {
        self.args.cache_respect_headers
            || self
                .args
                .cache_respect_headers_filter
                .as_ref()
                .is_some_and(|filter| filter.matches(request, None, false))
    }

    pub async fn intercept(
        self: Arc<Self>,
        worker: bool,
        id: u64,
        request: ProxiedRequest,
    ) -> InterceptDecision {
        let Ok(_permit) = self.lookups.try_acquire() else {
            return block(503, "Proxy busy");
        };
        match self.lookup(worker, id, &request).await {
            Ok(decision) => decision,
            Err(error) => {
                // Disk/metadata failures must not turn an offline request into an
                // origin fetch or terminate unrelated connections.
                tracing::error!(request_id=id, error=%format!("{error:#}"), "Cache lookup failed");
                self.finish(
                    self.cache_keys(&request).pending(),
                    (worker, id),
                    Outcome::Block(503),
                );
                block(503, "Cache unavailable")
            }
        }
    }

    async fn get(
        self: &Arc<Self>,
        keys: &cache::CacheKeys,
        historical: bool,
        request: &ProxiedRequest,
    ) -> Result<Option<Replay>> {
        let cache = self.cache.clone();
        let keys = keys.clone();
        let method = request.method().to_string();
        let respect_headers = keys.respect_headers;
        let hit =
            tokio::task::spawn_blocking(move || keys.lookup(&cache, historical, &method)).await??;
        if let Some(mut hit) = hit
            && self.cache_matches(request, hit.status, &hit.headers, hit.size)?
        {
            if !historical
                && !respect_headers
                && cache::redirect_expiry(&hit.headers, cache::epoch(), hit.status)
                    <= cache::epoch()
                && !self.redirect_target_cached(request, &hit).await?
            {
                return Ok(None);
            }
            // A replay must not assign one profile's ignored identifier to
            // another, including when the response predates the rule.
            let ignored = self.ignored_cookies(request);
            hit.headers.retain(|(name, value)| {
                !name.eq_ignore_ascii_case("set-cookie") || !cache::ignored_cookie(value, ignored)
            });
            return Ok(Some(hit));
        }
        Ok(None)
    }

    async fn redirect_target_cached(
        self: &Arc<Self>,
        request: &ProxiedRequest,
        redirect: &Replay,
    ) -> Result<bool> {
        if !matches!(request.method().as_str(), "GET" | "HEAD") {
            return Ok(false);
        }
        let Some((_, location)) = redirect
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("location"))
        else {
            return Ok(false);
        };
        let source = url::Url::parse(&request.uri().to_string())?;
        let Ok(target) = source.join(location) else {
            return Ok(false);
        };
        // A signed download already on disk needs no valid origin credential.
        // Follow ordinary redirect header handling to check the exact target
        // representation, preserving cookies/authentication on same-origin hops.
        // Never refresh a warm download just because its redirect signature aged.
        let cross_origin = source.origin() != target.origin();
        let fields = cache::headers(request.headers())
            .into_iter()
            .filter(|(name, _)| {
                !name.eq_ignore_ascii_case("host")
                    && !(cross_origin
                        && ["authorization", "cookie"]
                            .iter()
                            .any(|s| name.eq_ignore_ascii_case(s)))
            })
            .collect::<Vec<_>>();
        let target = ProxiedRequest::new(
            request.method().clone(),
            target.as_str().parse()?,
            request.version(),
            header_block(&fields)?,
            Bytes::new(),
            request.time(),
        );
        let keys = self.cache_keys(&target);
        let method = target.method().to_string();
        let cache = self.cache.clone();
        let hit =
            tokio::task::spawn_blocking(move || keys.lookup(&cache, false, &method)).await??;
        match hit {
            Some(hit) if (200..300).contains(&hit.status) => {
                self.cache_matches(&target, hit.status, &hit.headers, hit.size)
            }
            _ => Ok(false),
        }
    }

    async fn lookup(
        self: &Arc<Self>,
        worker: bool,
        id: u64,
        request: &ProxiedRequest,
    ) -> Result<InterceptDecision> {
        let uri = request.uri().to_string();
        let log_uri = log_target(request.uri(), &uri);
        let method = request.method().as_str();
        let source = if worker { "worker" } else { "visitor" };
        let policy = self.policy(worker);
        if matches!(
            uri.as_str(),
            "http://archivebox-proxy.localhost/health"
                | "https://archivebox-proxy.localhost/health"
        ) {
            return Ok(InterceptDecision::Respond {
                status: 200,
                headers: header_block(&[
                    ("Content-Type".into(), "application/json".into()),
                    ("X-ArchiveBox-Proxy-Source".into(), "proxy".into()),
                ])?,
                body: Bytes::from_static(b"{\"status\":\"ok\"}\n"),
            });
        }
        if self.args.public_only && !public_url(&uri) {
            return Ok(block(403, "Public web destinations only"));
        }
        let navigation = self.args.record
            && !worker
            && request.headers().get("sec-fetch-mode") == Some(b"navigate")
            && request.headers().get("sec-fetch-dest") == Some(b"document");
        if navigation {
            let this = self.clone();
            let uri = uri.clone();
            let method = method.to_owned();
            tokio::task::spawn_blocking(move || -> Result<()> {
                if !this.args.hook.is_empty() {
                    this.cache.enqueue(&uri, 10.0)?;
                }
                let _lock = this.log.lock().unwrap_or_else(|e| e.into_inner());
                hooks::append_log(
                    &this.cache.root.join("navigations.jsonl"),
                    &(serde_json::to_string(
                        &serde_json::json!({"time":cache::epoch(),"url":uri,"method":method}),
                    )? + "\n")
                        .into_bytes(),
                    false,
                )
            })
            .await??;
        }
        if self.skips_lookup(request) {
            return Ok(if policy == "offline" {
                block(504, "Archive replay miss")
            } else if !self.args.record
                && !self.args.replay
                && request.method() != "CONNECT"
                && !request.headers().contains_key("upgrade")
                && self.excluded(request)
            {
                // This request cannot produce a capture or be reused. Keep the
                // upstream exchange, but do not open a response capture file.
                tracing::info!(
                    flow_id = id,
                    source,
                    method,
                    "Forwarding HTTP request without capture"
                );
                InterceptDecision::ForwardWithoutHttpCapture
            } else {
                InterceptDecision::Forward
            });
        }
        let keys = self.cache_keys(request);
        let respect_headers = keys.respect_headers;
        if self.args.cache && policy != "record" {
            let hit = self
                .get(&keys, matches!(policy, "replay" | "offline"), request)
                .await?;
            // Count the initial lookup once per request, excluding cache bypass
            // and internal redirect checks. No persistent statistics writes.
            if self.args.interface == "tui" {
                if hit.is_some() {
                    &self.hits
                } else {
                    &self.misses
                }
                .fetch_add(1, Ordering::Relaxed);
            }
            if let Some(hit) = hit {
                tracing::info!("HIT {source} {id} {method} {log_uri}");
                return replay(hit, method, "disk cache");
            }
        }
        if self.args.replay && policy != "record" {
            let archive = self.archive.clone();
            let saved_request = request.clone();
            if let Some((status, fields, mut file)) =
                tokio::task::spawn_blocking(move || archive.lookup(&saved_request)).await??
            {
                let replay_source = fields
                    .iter()
                    .find(|(name, _)| name.eq_ignore_ascii_case("x-archivebox-proxy-source"))
                    .map(|(_, value)| value.clone())
                    .unwrap_or_else(|| "archive".into());
                let size = file.metadata()?.len();
                let hit =
                    if self.args.cache && self.cache_matches(request, status, &fields, size)? {
                        let cache = self.cache.clone();
                        let key = keys.storage(&fields).to_owned();
                        let method = method.to_owned();
                        tokio::task::spawn_blocking(move || -> Result<Option<Replay>> {
                            cache.put_with_policy(
                                &key,
                                status,
                                &fields,
                                Payload::Archive(&mut file),
                                &method,
                                respect_headers,
                            )?;
                            cache.get_with_policy(&key, false, &method, respect_headers)
                        })
                        .await??
                    } else {
                        cache::complete_response(status, &fields, size, method).then(|| Replay {
                            status,
                            headers: cache::response_headers(&fields, size, method, status),
                            size,
                            file,
                        })
                    };
                if let Some(hit) = hit {
                    tracing::info!("ARCHIVE {source} {id} {method} {log_uri}");
                    return replay(hit, method, &replay_source);
                }
            }
        }
        if self.args.cache && policy == "auto" {
            let key = keys.pending();
            let mut cancelled = false;
            loop {
                let waiting = {
                    let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(fill) = pending.get(key) {
                        Some(fill.result.subscribe())
                    } else {
                        pending.insert(
                            key.to_owned(),
                            Pending {
                                owner: (worker, id),
                                started: Instant::now(),
                                result: watch::channel(Outcome::Pending).0,
                            },
                        );
                        None
                    }
                };
                let Some(mut waiting) = waiting else {
                    break;
                };
                let outcome = loop {
                    let outcome = *waiting.borrow_and_update();
                    if outcome != Outcome::Pending {
                        break outcome;
                    }
                    tokio::select! {
                        _ = self.stop.cancelled() => return Ok(block(503,"Proxy shutting down")),
                        changed = waiting.changed() => { if changed.is_err() { break Outcome::Done; } }
                    }
                };
                if let Outcome::Block(status) = outcome {
                    return Ok(block(status, "Upstream response incomplete"));
                }
                if let Some(hit) = self.get(&keys, false, request).await? {
                    tracing::info!("HIT {source} {id} {method} {log_uri}");
                    return replay(hit, method, "disk cache");
                }
                if outcome != Outcome::Cancelled || cancelled {
                    break;
                }
                // One cancelled download can share a replacement, but repeated
                // cancellations mean clients may only want a response prefix.
                // Let those waiters forward independently instead of serializing
                // them behind clients that will never finish filling the cache.
                cancelled = true;
            }
        }
        tracing::info!(
            "{} {source} {id} {method} {log_uri}",
            if policy == "offline" { "BLOCK" } else { "MISS" }
        );
        Ok(if policy == "offline" {
            block(504, "Archive replay miss")
        } else {
            InterceptDecision::Forward
        })
    }

    fn finish(&self, key: &str, owner: (bool, u64), outcome: Outcome) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        if pending.get(key).is_some_and(|fill| fill.owner == owner)
            && let Some(fill) = pending.remove(key)
        {
            fill.result.send_replace(outcome);
        }
    }

    async fn event(self: Arc<Self>, worker: bool, event: ProxyEvent) -> Result<bool> {
        match event {
            ProxyEvent::RequestComplete {
                id,
                request,
                response,
                body_file,
                cancelled,
            } => {
                let keys = self.cache_keys(&request);
                let respect_headers = keys.respect_headers;
                let key = keys.pending();
                let owner = (worker, id);
                let source = if worker { "worker" } else { "visitor" };
                let method = request.method().as_str();
                // With disk capture enabled, a complete origin response always
                // has a file. Routing and replay can also emit completion events.
                if body_file.is_none()
                    && (!response.body_metadata().truncated
                        || response.headers().get("x-archivebox-proxy-cache") == Some(b"HIT"))
                {
                    self.finish(key, owner, Outcome::Block(response.status().as_u16()));
                    return Ok(false);
                }
                let mut outcome = Outcome::Done;
                let result: Result<bool> = async {
                    // Disk capture keeps only a preview in memory. Proxelar hands
                    // us the file only after the complete response has been flushed.
                    if request.body_metadata().truncated
                        || (response.body_metadata().truncated && body_file.is_none())
                    {
                        if response.body_metadata().truncated
                            && (response.body_metadata().total_seen as u64) < self.args.body_limit
                            && !request.body_metadata().truncated
                        {
                            outcome = if cancelled {
                                Outcome::Cancelled
                            } else {
                                Outcome::Block(502)
                            };
                        }
                        tracing::warn!(
                            status = response.status().as_u16(),
                            cancelled,
                            "Capture incomplete or exceeded body limit: {source} {id} {method} {}",
                            log_target(request.uri(), &request.uri().to_string())
                        );
                    } else if let Some(file) = body_file
                        && self.args.cache
                        && self.policy(worker) != "offline"
                        && !self.excluded(&request)
                    {
                        let mut fields = cache::headers(response.headers());
                        let status = response.status().as_u16();
                        // Filtered responses (including rate limits) have no cache
                        // row. Keep their HTTP status visible alongside the MISS.
                        let log_response = |stored: bool| {
                            tracing::info!(
                                "{} {source} {id} {status} {} {}",
                                if stored { "STORED" } else { "UNCACHED" },
                                request.method(),
                                log_target(request.uri(), &request.uri().to_string())
                            );
                        };
                        if !self.cache_matches(
                            &request,
                            status,
                            &fields,
                            response.body_metadata().total_seen as u64,
                        )? {
                            log_response(false);
                            return Ok(false);
                        }
                        // A public response can include a per-client cookie. Strip
                        // it only from the selected disk copy, after the live
                        // client and cache_filter have seen the original headers.
                        // The usual private/no-store and expiry checks still apply.
                        if let Some(filter) = &self.args.cache_strip_set_cookie_filter
                            && response.headers().contains_key("set-cookie")
                            && filter.matches(&request, Some(&response), false)
                            && fields.iter().any(|(name, value)| {
                                name.eq_ignore_ascii_case("cache-control")
                                    && value
                                        .split(',')
                                        .any(|part| part.trim().eq_ignore_ascii_case("public"))
                            })
                        {
                            fields.retain(|(name, _)| !name.eq_ignore_ascii_case("set-cookie"));
                        }
                        let cache = self.cache.clone();
                        let key = keys.storage(&fields).to_owned();
                        let method = method.to_owned();
                        // Proxelar already spooled the response on disk. Consume
                        // its descriptor directly instead of serializing the body
                        // through another HTTP client, socket, and Python buffer.
                        let stored = tokio::task::spawn_blocking(move || -> Result<bool> {
                            let mut file = file.try_clone()?;
                            file.rewind()?;
                            cache.put_with_policy(
                                &key,
                                status,
                                &fields,
                                Payload::Capture(&mut file),
                                &method,
                                respect_headers,
                            )
                        })
                        .await??;
                        log_response(stored);
                        return Ok(stored);
                    }
                    Ok(false)
                }
                .await;
                self.finish(
                    key,
                    owner,
                    if result.is_err() {
                        Outcome::Block(503)
                    } else {
                        outcome
                    },
                );
                result
            }
            ProxyEvent::RequestIntercepted { .. } => {
                unreachable!("native interception does not enqueue lookups")
            }
            event => {
                if matches!(event, ProxyEvent::Error { .. }) {
                    for (_, fill) in self
                        .pending
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .drain()
                    {
                        fill.result.send_replace(Outcome::Done);
                    }
                }
                let this = self.clone();
                tokio::task::spawn_blocking(move || -> Result<()> {
                    let _lock = this.log.lock().unwrap_or_else(|e| e.into_inner());
                    hooks::append_log(
                        &this.cache.root.join("events.jsonl"),
                        &(serde_json::to_string(&event)? + "\n").into_bytes(),
                        false,
                    )
                })
                .await?
                .map(|()| false)
            }
        }
    }

    pub async fn events(
        self: Arc<Self>,
        worker: bool,
        mut events: mpsc::Receiver<ProxyEvent>,
        ui_events: Option<mpsc::Sender<ProxyEvent>>,
    ) -> Result<()> {
        let mut jobs = JoinSet::new();
        loop {
            tokio::select! {
                _=self.stop.cancelled()=>{events.close();break;},
                Some(done)=jobs.join_next(),if !jobs.is_empty()=>{ report(done); },
                event=events.recv()=>{
                    let Some(event)=event else{break;};
                    if jobs.len()>=128 && let Some(done)=jobs.join_next().await {report(done);}
                    jobs.spawn(self.clone().display_event(worker,event,ui_events.clone()));
                }
            }
        }
        while let Some(event) = events.recv().await {
            if jobs.len() >= 128
                && let Some(done) = jobs.join_next().await
            {
                report(done);
            }
            jobs.spawn(self.clone().display_event(worker, event, ui_events.clone()));
        }
        while let Some(done) = jobs.join_next().await {
            report(done);
        }
        Ok(())
    }

    async fn display_event(
        self: Arc<Self>,
        worker: bool,
        event: ProxyEvent,
        ui_events: Option<mpsc::Sender<ProxyEvent>>,
    ) -> Result<()> {
        // Keep inspection metadata without retaining another capture file.
        // Publish the completed row after persistence so the save indicator
        // describes cache.put's result, not merely receiving an upstream body.
        let mut display = ui_events.as_ref().map(|_| event.clone());
        if let Some(ProxyEvent::RequestComplete { body_file, .. }) = &mut display {
            *body_file = None;
        }
        let result = self.event(worker, event).await;
        if let (Some(mut display), Some(ui_events)) = (display, ui_events) {
            if let ProxyEvent::RequestComplete { response, .. } = &mut display {
                let source = Self::display_source(response);
                let mut headers = response.headers().clone();
                headers.set("x-archivebox-proxy-source", source.as_bytes())?;
                // This copy goes only to the inspector. Ignore an upstream
                // cache marker: only this process can confirm it saved a body.
                headers.remove("x-archivebox-proxy-cache");
                if matches!(result, Ok(true)) {
                    headers.set("x-archivebox-proxy-cache", "STORED")?;
                }
                **response = ProxiedResponse::new_with_body_metadata(
                    response.status(),
                    response.version(),
                    headers,
                    response.body().clone(),
                    response.body_metadata(),
                    response.time(),
                );
            }
            let _ = ui_events.try_send(display);
        }
        result.map(|_| ())
    }

    pub fn cache_hits(&self) -> (u64, u64) {
        (
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    fn display_source(response: &ProxiedResponse) -> &'static str {
        if response.headers().contains_key("x-proxelar-proxy-error")
            || response.headers().get("x-archivebox-proxy-cache") == Some(b"ERROR")
        {
            return "↫ internal";
        }
        match response.headers().get("x-archivebox-proxy-source") {
            Some(b"disk cache") => "💾 disk",
            Some(b"WACZ") => "📦 wacz",
            Some(b"responses") => "↔️ responses",
            Some(b"proxy") => "↫ internal",
            _ => "🌐 web",
        }
    }

    pub async fn maintenance(self: Arc<Self>) -> Result<()> {
        loop {
            {
                let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
                pending.retain(|_, fill| {
                    if fill.started.elapsed() < Duration::from_secs(120) {
                        true
                    } else {
                        fill.result.send_replace(Outcome::Done);
                        false
                    }
                });
            }
            let this = self.clone();
            // Maintenance failure must not stop healthy listeners. Keep each
            // operation independent so a cache error cannot prevent archive
            // discovery; the next attempt remains the normal scheduled tick.
            if let Err(error) = tokio::task::spawn_blocking(move || {
                if this.args.cache
                    && let Err(error) = this.cache.prune()
                {
                    tracing::error!(error=%format!("{error:#}"), "Cache maintenance failed");
                }
                if this.args.replay
                    && let Err(error) = this.archive.refresh()
                {
                    tracing::error!(error=%format!("{error:#}"), "Archive maintenance failed");
                }
            })
            .await
            {
                tracing::error!(%error, "Maintenance task failed");
            }
            tokio::select! {_=self.stop.cancelled()=>break,_=tokio::time::sleep(Duration::from_secs(60))=>{}}
        }
        Ok(())
    }
}

fn report(done: Result<Result<()>, tokio::task::JoinError>) {
    match done {
        Ok(Ok(())) => {}
        Ok(Err(error)) => tracing::error!(%error,"Capture persistence failed"),
        Err(error) => tracing::error!(%error,"Capture task failed"),
    }
}
fn block(status: u16, message: &'static str) -> InterceptDecision {
    let mut fields = vec![("X-ArchiveBox-Proxy-Source".into(), "proxy".into())];
    // Respond bypasses Proxelar's Block helper so we can identify the source in
    // the TUI. Preserve its error marker for clients handling proxy failures.
    if (500..600).contains(&status) {
        fields.push(("X-ArchiveBox-Proxy-Cache".into(), "ERROR".into()));
    }
    InterceptDecision::Respond {
        status,
        headers: header_block(&fields).expect("static response headers are valid"),
        body: Bytes::from_static(message.as_bytes()),
    }
}
fn header_block(fields: &[(String, String)]) -> Result<HeaderBlock> {
    let mut headers = HeaderBlock::new();
    for (name, value) in fields {
        let bytes = if value.chars().all(|c| (c as u32) <= 255) {
            value.chars().map(|c| c as u8).collect()
        } else {
            value.as_bytes().to_vec()
        };
        headers.push(HeaderField::new(name.as_bytes(), bytes)?);
    }
    Ok(headers)
}
fn replay(mut hit: Replay, method: &str, source: &str) -> Result<InterceptDecision> {
    // A cached archive replay is now served from the disk cache. Replace the
    // stored origin marker so inspection describes this request's actual path.
    hit.headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case("x-archivebox-proxy-source"));
    hit.headers
        .push(("X-ArchiveBox-Proxy-Source".into(), source.into()));
    hit.headers
        .retain(|(name, _)| !name.eq_ignore_ascii_case("x-archivebox-proxy-cache"));
    hit.headers
        .push(("X-ArchiveBox-Proxy-Cache".into(), "HIT".into()));
    let headers = match header_block(&hit.headers).and_then(|headers| {
        http::StatusCode::from_u16(hit.status)?;
        Ok(headers)
    }) {
        Ok(headers) => headers,
        Err(error) => {
            tracing::warn!(%error,"Local replay failed");
            return Ok(block(504, "Archive replay unavailable"));
        }
    };
    let size = if method == "HEAD" { 0 } else { hit.size };
    use tokio::io::AsyncReadExt;
    let stream = tokio_util::io::ReaderStream::with_capacity(
        tokio::fs::File::from_std(hit.file).take(size),
        size.clamp(1, 128 * 1024) as usize,
    )
    .map(|chunk| {
        chunk.map(BodyFrame::Data).map_err(|error| {
            proxelar_proto::ProtocolError::new(proxelar_proto::ErrorKind::Io, error.to_string())
        })
    });
    Ok(InterceptDecision::RespondStream {
        status: hit.status,
        headers,
        body: ProxyBody::new(stream)
            .with_trailer_hint(false)
            .with_exact_length(size),
    })
}
fn public_url(uri: &str) -> bool {
    let Ok(url) = url::Url::parse(uri) else {
        return false;
    };
    if !matches!(url.scheme(), "http" | "https")
        || !matches!(url.port(), None | Some(80) | Some(443))
    {
        return false;
    }
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host == "localhost"
        || [".localhost", ".local", ".internal", ".home.arpa"]
            .iter()
            .any(|suffix| host.ends_with(suffix))
    {
        return false;
    }
    match host.parse::<IpAddr>() {
        Ok(ip) => public_ip(ip),
        Err(_) => true,
    }
}
fn public_ip(ip: IpAddr) -> bool {
    use std::sync::OnceLock;
    if let IpAddr::V6(ip) = ip
        && let Some(v4) = ip.to_ipv4_mapped()
    {
        return public_ip(IpAddr::V4(v4));
    }
    if ip.is_multicast() {
        return false;
    }
    // Preserve the existing public-only filter across the runtime migration,
    // including IANA special-use ranges and their globally routed exceptions.
    // The deployment firewall still checks the address actually dialed.
    static RANGES: OnceLock<(Vec<ipnet::IpNet>, Vec<ipnet::IpNet>)> = OnceLock::new();
    let (private, exceptions) = RANGES.get_or_init(|| {
        let private = [
            "0.0.0.0/8",
            "10.0.0.0/8",
            "100.64.0.0/10",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "172.16.0.0/12",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "192.168.0.0/16",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "240.0.0.0/4",
            "::1/128",
            "::/128",
            "64:ff9b:1::/48",
            "100::/64",
            "2001::/23",
            "2001:db8::/32",
            "2002::/16",
            "3fff::/20",
            "fc00::/7",
            "fe80::/10",
        ];
        let exceptions = [
            "192.0.0.9/32",
            "192.0.0.10/32",
            "2001:1::1/128",
            "2001:1::2/128",
            "2001:3::/32",
            "2001:4:112::/48",
            "2001:20::/28",
            "2001:30::/28",
        ];
        (
            private
                .into_iter()
                .map(|v| v.parse().expect("valid special-use network"))
                .collect(),
            exceptions
                .into_iter()
                .map(|v| v.parse().expect("valid special-use exception"))
                .collect(),
        )
    });
    !private.iter().any(|range| range.contains(&ip))
        || exceptions.iter().any(|range| range.contains(&ip))
}

#[cfg(test)]
mod log_target_tests {
    use super::log_target;

    #[test]
    fn github_and_blob_credentials_do_not_enter_proxy_logs() {
        for target in [
            "https://api.github.com/repos/ArchiveBox/ArchiveBox/actions/runs?token=not-a-secret",
            "https://uploads.github.com/repos/ArchiveBox/ArchiveBox/releases/7/assets?token=not-a-secret",
            "https://release-assets.githubusercontent.com/archive.zip?token=not-a-secret",
            "https://pkg-containers.githubusercontent.com/blobs/sha256:42?token=not-a-secret",
            "https://token.actions.githubusercontent.com/_services/token?token=not-a-secret",
            "https://results-receiver.actions.githubusercontent.com/twirp/ListArtifacts?token=not-a-secret",
            "https://productionresultssa0.blob.core.windows.net/actions-results/archive.zip?sig=not-a-secret",
            "https://API.GITHUB.COM./path?token=not-a-secret",
        ] {
            let uri = target.parse().unwrap();
            assert_eq!(log_target(&uri, target), target.split_once('?').unwrap().0);
        }
    }

    #[test]
    fn url_userinfo_does_not_enter_proxy_logs() {
        let target = "https://user:not-a-secret@github.com:443/repo?token=not-a-secret";
        let uri = target.parse().unwrap();
        assert_eq!(log_target(&uri, target), "https://github.com:443/repo");
    }

    #[test]
    fn public_vendor_generation_stays_visible() {
        let target = "https://storage.googleapis.com/chrome-for-testing-public/157.0.8103.38/linux64/chrome-linux64.zip?generation=1793667047341974";
        let uri = target.parse().unwrap();
        assert_eq!(log_target(&uri, target), target);
    }
}
