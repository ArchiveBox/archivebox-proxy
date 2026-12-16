//! Proxelar owns the transports; its native interception callback owns cache decisions.
use anyhow::{Context, Result};
use archivebox_proxy_engine::{
    archive::Archive,
    cache::Cache,
    cli::{self, Args},
    hooks::HookRunner,
    runtime::Runtime,
    trust,
};
use proxyapi::{
    CaptureCompletion, DnsConfig, InterceptConfig, InterceptDecision, Proxy, ProxyConfig,
    ProxyMode, WireGuardConfig,
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, IsTerminal, Write},
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{sync::mpsc, task::JoinSet};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::{Layer, layer::SubscriberExt, util::SubscriberInitExt};

fn tui_header(runtime: &Runtime, width: u16) -> proxelar::tui::Text<'static> {
    use proxelar::tui::format_size;
    use proxelar::tui::{Color, Line, Span, Style, Text};
    // These are in-memory totals maintained by publication, pruning and archive
    // discovery. Rendering never takes a database lock or touches the disk.
    let (bytes, bodies) = runtime.cache.totals();
    let (archive_bytes, archives) = runtime.archive.totals();
    let (hits, misses) = runtime.cache_hits();
    let size = |bytes: u64| {
        if bytes >= 1 << 30 {
            format!("{:.1}GB", bytes as f64 / (1u64 << 30) as f64)
        } else {
            format_size(bytes as usize)
        }
    };
    let rate = if hits + misses == 0 {
        "—".into()
    } else {
        format!("{:.1}%", 100.0 * hits as f64 / (hits + misses) as f64)
    };
    let stats = [
        format!("archivebox-proxy v{}", env!("CARGO_PKG_VERSION")),
        format!(
            "Disk cache  {} / {:.0}GB · {bodies} {}",
            size(bytes),
            runtime.args.cache_gb,
            if bodies == 1 { "body" } else { "bodies" }
        ),
        format!("Disk lookups  {rate} hit · {hits}/{}", hits + misses),
        format!(
            "WACZ  {} · {archives} {}",
            size(archive_bytes),
            if archives == 1 { "file" } else { "files" }
        ),
    ];
    let red = Style::default().fg(Color::Rgb(235, 80, 80));
    let credit = Style::default().fg(Color::Rgb(102, 190, 195));
    if width < 120 {
        return Text::from(vec![
            Line::from(vec![
                Span::styled("ARCHIVEBOX PROXY", red),
                Span::raw("  ·  Powered by Proxelar"),
            ]),
            Line::from(stats[1].clone()),
            Line::from(stats[2].clone()),
            Line::from(stats[3].clone()),
        ]);
    }
    const LOGO: [&str; 5] = [
        " ██  ███   ███ █  █ ███ █  █ ████ ███   ██  █  █    ███  ███   ██  █  █ █  █",
        "█  █ █  █ █    █  █  █  █  █ █    █  █ █  █ █  █    █  █ █  █ █  █ █  █ █  █",
        "████ ███  █    ████  █  █  █ ███  ███  █  █  ██     ███  ███  █  █  ██   ██ ",
        "█  █ █ █  █    █  █  █  █  █ █    █  █ █  █ █  █    █    █ █  █  █ █  █  █  ",
        "█  █ █  █  ███ █  █ ███  ██  ████ ███   ██  █  █    █    █  █  ██  █  █  █  ",
    ];
    const PROXELAR: [&str; 4] = [
        "Powered by",
        r" _  _   _       _       _  _ ",
        r"|_)|_) / \ \/ |_ |   /_\|_)",
        r"|  | \ \_/ /\ |_ |__ | || \",
    ];
    // Proxelar assets/logo.png, MIT (see patches/Proxelar.LICENSE-MIT).
    // Precomputed pixels avoid an image decoder or filesystem
    // work during rendering. Half blocks show two pixel rows per terminal row.
    const PIXELS: &[u8; 288] = include_bytes!("proxelar-logo.rgb");
    let left_width = usize::from(width).saturating_sub(32);
    let mut lines = Vec::with_capacity(8);
    for row in 0..8 {
        let left = if row < 5 {
            LOGO[row].to_string()
        } else {
            stats[row - 4].clone()
        };
        let padding = left_width.saturating_sub(left.chars().count());
        let mut spans = vec![
            Span::styled(left, if row < 5 { red } else { Style::default() }),
            Span::raw(" ".repeat(padding)),
        ];
        if row < 4 {
            spans.push(Span::styled(PROXELAR[row], credit));
        } else {
            spans.push(Span::raw("        "));
            for column in 0..12 {
                let top = ((row - 4) * 24 + column) * 3;
                let bottom = top + 36;
                spans.push(Span::styled(
                    "▀",
                    Style::default()
                        .fg(Color::Rgb(PIXELS[top], PIXELS[top + 1], PIXELS[top + 2]))
                        .bg(Color::Rgb(
                            PIXELS[bottom],
                            PIXELS[bottom + 1],
                            PIXELS[bottom + 2],
                        )),
                ));
            }
        }
        lines.push(Line::from(spans));
    }
    Text::from(lines)
}

struct Log {
    file: File,
    path: PathBuf,
    size: u64,
}
impl Log {
    fn open(path: PathBuf) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let size = file.metadata()?.len();
        Ok(Self { file, path, size })
    }
}
impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.size > 0 && self.size.saturating_add(bytes.len() as u64) > 16 * 1024 * 1024 {
            fs::rename(&self.path, self.path.with_extension("log.1"))?;
            self.file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            self.size = 0;
        }
        let count = self.file.write(bytes)?;
        self.size += count as u64;
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}
async fn run() -> Result<()> {
    let mut args = Args::parse_checked()?;
    let _ = rustls::crypto::ring::default_provider().install_default();
    if cli::certificates(&args)? {
        return Ok(());
    }
    if let Some((program, arguments)) = args.exec.split_first() {
        use std::os::unix::process::CommandExt;
        // ArchiveBox's server and capture hooks must use the same trust/routing
        // configuration. Exec leaves only the requested application running.
        let environment =
            trust::hook_environment(&args.data, &args.data.join("ca"), &args.worker_proxy)?;
        return Err(std::process::Command::new(program)
            .args(arguments)
            .envs(environment)
            .exec()
            .into());
    }
    let tui = args.interface == "tui";
    anyhow::ensure!(
        !tui || (io::stdin().is_terminal() && io::stdout().is_terminal()),
        "--interface tui requires an interactive terminal"
    );
    fs::create_dir_all(&args.data)?;
    fs::set_permissions(&args.data, fs::Permissions::from_mode(0o700))?;
    // A bounded logging worker keeps filesystem writes off network tasks. It
    // cannot retain an unbounded queue when the log disk is slow.
    let (writer, _guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
        .buffered_lines_limit(1024)
        .finish(Log::open(args.data.join("proxy.log"))?);
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"))
        .add_directive("archivebox_proxy_engine=info".parse()?)
        .add_directive("proxyapi::proxy=info".parse()?);
    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_target(false)
                .with_writer(writer),
        )
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_target(false)
                .with_writer(std::io::stderr)
                .with_filter(if tui {
                    tracing_subscriber::filter::LevelFilter::OFF
                } else if args.verbose {
                    tracing_subscriber::filter::LevelFilter::INFO
                } else {
                    tracing_subscriber::filter::LevelFilter::WARN
                }),
        )
        .init();
    #[cfg(unix)]
    {
        // Thousands of independent browser/download connections need descriptors
        // for sockets and disk bodies; stay within the administrator's hard cap.
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        unsafe {
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 && limit.rlim_cur < 65536 {
                limit.rlim_cur = 65536.min(limit.rlim_max);
                libc::setrlimit(libc::RLIMIT_NOFILE, &limit);
            }
        }
    }
    if let Some(collection) = &args.archivebox_dir
        && args.record
    {
        anyhow::ensure!(
            collection.join("index.sqlite3").is_file(),
            "--archivebox-dir must be an initialized ArchiveBox collection"
        );
        let mut command = args.archivebox_command.clone();
        command.extend(["add".into(), "--depth=0".into()]);
        if let Some(persona) = &args.persona {
            command.extend(["--persona".into(), persona.clone()]);
        }
        command.push("{url}".into());
        args.hook.push(command);
    }
    let ca_dir = args.data.join("ca");
    proxyapi::ca::Ssl::load_or_generate(&ca_dir)?;
    let env = trust::hook_environment(&args.data, &ca_dir, &args.worker_proxy)?;
    let cache = Arc::new(Cache::new(
        &args.data,
        (args.cache_gb * 1024.0_f64.powi(3)) as u64,
        args.cache_ttl as f64,
        args.cache_respect_headers,
    )?);
    let archive = Arc::new(Archive::new(
        args.archive.as_deref(),
        &args.data.join("archive-index.sqlite3"),
    )?);
    if args.replay {
        let archive = archive.clone();
        tokio::task::spawn_blocking(move || archive.refresh()).await??;
    }
    let stop = CancellationToken::new();
    let args = Arc::new(args);
    let runtime = Arc::new(Runtime::new(
        cache.clone(),
        archive,
        args.clone(),
        stop.clone(),
    ));
    let mut listeners = JoinSet::new();
    let mut background = JoinSet::new();
    let (ui_tx, ui_rx) = mpsc::channel(1024);
    let interactive = InterceptConfig::new();
    let (replay_tx, replay_rx) = mpsc::channel(32);
    let mut replay_rx = Some(replay_rx);
    let log_start = fs::metadata(args.data.join("proxy.log"))?.len();
    // Both listeners share the bounded background disk capture budget.
    let capture_completion = CaptureCompletion::new(64, Duration::from_secs(30));
    for worker in [true, false] {
        let (events_tx, events_rx) = mpsc::channel(4096);
        let state = runtime.clone();
        let interactive = interactive.clone();
        let ui_events = ui_tx.clone();
        let intercept = InterceptConfig::with_handler(move |id, request| {
            let state = state.clone();
            let interactive = interactive.clone();
            let ui_events = ui_events.clone();
            async move {
                // Interactive inspection precedes cache lookup. Toggling the
                // TUI interceptor must never disable the native cache handler.
                if tui && interactive.is_enabled() {
                    match interactive.intercept(id, request.clone(), &ui_events).await {
                        Ok(InterceptDecision::Forward) => {}
                        Ok(decision) => return decision,
                        Err(_) => {
                            return InterceptDecision::Block {
                                status: 504,
                                body: bytes::Bytes::new(),
                            };
                        }
                    }
                }
                state.intercept(worker, id, request).await
            }
        });
        let mode = if worker {
            ProxyMode::Forward
        } else {
            mode(&args)?
        };
        let address = if worker {
            cli::address(&args.worker_bind, args.worker_port)
        } else {
            cli::address(&args.bind, args.port)
        };
        let proxy = Proxy::new(ProxyConfig {
            addr: address
                .parse()
                .with_context(|| format!("Invalid listener address: {address}"))?,
            mode,
            event_tx: events_tx,
            ca_dir: ca_dir.clone(),
            upstream_tls: args.upstream_tls.clone(),
            intercept: Some(intercept),
            body_capture_limit: Some(usize::try_from(args.body_limit)?),
            replay_rx: if tui && !worker {
                replay_rx.take()
            } else {
                None
            },
        })
        .with_body_capture_directory(Some(args.data.clone()))
        .with_capture_completion(Some(capture_completion.clone()));
        // Both listeners can fetch a cache miss. Proxelar opens these sockets
        // itself, so setting HTTPS_PROXY on the client alone cannot route them.
        let proxy = match &args.upstream_proxy {
            Some(upstream) => proxy.with_upstream_proxy(upstream.clone()),
            None => proxy,
        };
        let proxy = match &args.route_rules {
            Some(rules) => proxy.with_route_rules(Arc::clone(rules)),
            None => proxy,
        };
        let shutdown = stop.clone();
        listeners.spawn(async move {
            proxy
                .start(shutdown.cancelled_owned())
                .await
                .map_err(anyhow::Error::from)
        });
        background.spawn(
            runtime
                .clone()
                .events(worker, events_rx, tui.then(|| ui_tx.clone())),
        );
    }
    // Observe bound listeners before reporting readiness. Binding errors from
    // either transport are propagated instead of accepting a stale CA as proof.
    let readiness = async {
        wait_listener(&args.worker_bind, args.worker_port).await?;
        if matches!(args.mode.as_str(), "forward" | "socks5")
            || (args.mode == "reverse"
                && !args.target.as_deref().unwrap_or("").starts_with("http3://"))
        {
            wait_listener(&args.bind, args.port).await?;
        } else {
            // UDP protocols have no connect handshake. Proxelar emits its
            // readiness message only after bind; inspect our shared log.
            let expected = match args.mode.as_str() {
                "dns" => "DNS proxy listening on ",
                "udp" => "UDP proxy listening on ",
                "wireguard" => "WireGuard proxy listening on ",
                _ => "Reverse HTTP/3 proxy listening on ",
            };
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    use tokio::io::{AsyncReadExt, AsyncSeekExt};
                    let mut file = tokio::fs::File::open(args.data.join("proxy.log")).await?;
                    let len = file.metadata().await?.len();
                    file.seek(std::io::SeekFrom::Start(
                        log_start.min(len).max(len.saturating_sub(65536)),
                    ))
                    .await?;
                    let mut bytes = Vec::new();
                    file.take(65536).read_to_end(&mut bytes).await?;
                    let log = String::from_utf8_lossy(&bytes);
                    if log.to_lowercase().contains(&expected.to_lowercase()) {
                        return Ok::<_, anyhow::Error>(());
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await??;
        }
        Ok::<_, anyhow::Error>(())
    };
    let ready = tokio::select! {
        result=readiness=>result,
        ended=listeners.join_next()=>Err(anyhow::anyhow!("Proxy listener stopped during startup: {ended:?}")),
    };
    if let Err(error) = ready {
        stop.cancel();
        while listeners.join_next().await.is_some() {}
        while background.join_next().await.is_some() {}
        return Err(error);
    }
    background.spawn(runtime.clone().maintenance());
    let hook_stop = CancellationToken::new();
    let hook = if args.record {
        let runner = HookRunner::new(cache, args.hook.clone(), env, args.archivebox_dir.clone());
        let shutdown = hook_stop.clone();
        Some(tokio::spawn(async move { runner.run(shutdown).await }))
    } else {
        None
    };
    tracing::info!(
        "Proxy on {}; worker proxy {}; CA {}",
        cli::address(&args.bind, args.port),
        args.worker_proxy,
        ca_dir.join("proxelar-ca.pem").display()
    );
    if tui {
        let shutdown = stop.clone();
        let ui_runtime = runtime.clone();
        background.spawn(async move {
            if let Err(error) = proxelar::tui::run_with_config(
                ui_rx,
                interactive,
                replay_tx,
                None,
                shutdown,
                proxelar::tui::TuiConfig {
                    title: format!("archivebox-proxy v{} · Proxelar", env!("CARGO_PKG_VERSION")),
                    header: Some(Arc::new(move |width| tui_header(&ui_runtime, width))),
                    response_size_suffix: Some(|response| {
                        if response.headers().get("x-archivebox-proxy-cache") == Some(b"STORED") {
                            " 💾"
                        } else {
                            ""
                        }
                    }),
                    response_column: Some(proxelar::tui::ResponseColumn {
                        title: "Source",
                        width: 13,
                        value: |response| {
                            if let Some(source) =
                                response.headers().get("x-archivebox-proxy-source")
                            {
                                String::from_utf8_lossy(source).into_owned()
                            } else if response.headers().contains_key("x-proxelar-proxy-error")
                                || response.headers().get("x-archivebox-proxy-cache")
                                    == Some(b"ERROR")
                            {
                                "↫ internal".into()
                            } else {
                                "🌐 web".into()
                            }
                        },
                    }),
                    ..Default::default()
                },
            )
            .await
            {
                tracing::error!("TUI error: {error}");
            }
            Ok(())
        });
    } else {
        cli::startup(&args, &args.worker_proxy, &ca_dir);
    }
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let result = tokio::select! {
        _=tokio::signal::ctrl_c()=>Ok(()),
        _=terminate.recv()=>Ok(()),
        ended=listeners.join_next()=>Err(anyhow::anyhow!("Proxy listener stopped: {ended:?}")),
        ended=background.join_next()=> match ended {
            Some(Ok(Ok(()))) if tui => Ok(()),
            other => Err(anyhow::anyhow!("Proxy task stopped: {other:?}")),
        },
    };
    // Hooks keep their worker proxy until their process groups have exited.
    // Then listeners close and completed captures drain from their native queues.
    hook_stop.cancel();
    if let Some(hook) = hook {
        hook.await??;
    }
    stop.cancel();
    while let Some(done) = listeners.join_next().await {
        done??;
    }
    while let Some(done) = background.join_next().await {
        done??;
    }
    result
}
fn mode(args: &Args) -> Result<ProxyMode> {
    Ok(match args.mode.as_str() {
        "forward" => ProxyMode::Forward,
        "socks5" => ProxyMode::Socks5,
        "dns" => ProxyMode::Dns {
            config: DnsConfig::new(args.dns_upstream.parse()?),
        },
        "udp" => ProxyMode::Udp {
            target: args.target.as_ref().context("--target required")?.parse()?,
        },
        "reverse" => ProxyMode::Reverse {
            target: args.target.as_ref().context("--target required")?.parse()?,
        },
        "wireguard" => {
            let (config, _) = WireGuardConfig::load_or_generate(
                &args.data.join("ca"),
                args.wireguard_endpoint
                    .as_deref()
                    .context("--wireguard-endpoint required")?,
                DnsConfig::new(args.dns_upstream.parse()?),
            )?;
            ProxyMode::WireGuard { config }
        }
        _ => anyhow::bail!("unknown proxy mode"),
    })
}
async fn wait_listener(host: &str, port: u16) -> Result<()> {
    let host = match host {
        "0.0.0.0" => "127.0.0.1",
        "::" => "::1",
        host => host,
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match tokio::net::TcpStream::connect((host, port)).await {
                Ok(stream) => {
                    drop(stream);
                    return;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(25)).await,
            }
        }
    })
    .await
    .context("Proxy listener did not become ready")
}
