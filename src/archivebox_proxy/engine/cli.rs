//! Public command line and environment settings shared by both native listeners.
use anyhow::{Context, Result, bail};
use clap::{Arg, ArgAction, ArgGroup, Command};
use proxyapi::{FlowFilter, RouteRules, UpstreamProxyConfig, UpstreamTlsConfig};
use serde::Deserialize;
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

#[derive(Default, Deserialize)]
struct RulesFile {
    #[serde(flatten)]
    routes: RouteRules,
    cache_filter: Option<String>,
    cache_key_headers_filter: Option<String>,
    #[serde(default)]
    cache_ignore_headers: Vec<String>,
    #[serde(default)]
    cache_ignore_cookies: Vec<String>,
    cache_ignore_cookies_filter: Option<String>,
    cache_share_identity_filter: Option<String>,
    cache_respect_headers_filter: Option<String>,
    cache_strip_set_cookie_filter: Option<String>,
}

#[derive(Debug)]
pub struct Args {
    pub interface: String,
    pub mode: String,
    pub bind: String,
    pub port: u16,
    pub target: Option<String>,
    pub upstream_proxy: Option<UpstreamProxyConfig>,
    pub upstream_tls: UpstreamTlsConfig,
    pub wireguard_endpoint: Option<String>,
    pub dns_upstream: String,
    pub data: PathBuf,
    pub archivebox_dir: Option<PathBuf>,
    pub archive: Option<PathBuf>,
    pub persona: Option<String>,
    pub record: bool,
    pub cache: bool,
    pub replay: bool,
    pub public_only: bool,
    pub cache_respect_headers: bool,
    pub verbose: bool,
    pub policy: String,
    pub worker_policy: String,
    pub cache_gb: f64,
    pub cache_ttl: u64,
    pub cache_key_headers: String,
    pub cache_exclude: Option<regex::Regex>,
    pub route_rules: Option<Arc<RouteRules>>,
    pub cache_filter: Option<FlowFilter>,
    pub cache_key_headers_filter: Option<FlowFilter>,
    pub cache_ignore_headers: Vec<String>,
    pub cache_ignore_cookies: Vec<String>,
    pub cache_ignore_cookies_filter: Option<FlowFilter>,
    pub cache_share_identity_filter: Option<FlowFilter>,
    pub cache_respect_headers_filter: Option<FlowFilter>,
    pub cache_strip_set_cookie_filter: Option<FlowFilter>,
    pub hook: Vec<Vec<String>>,
    pub exec: Vec<String>,
    pub archivebox_command: Vec<String>,
    pub worker_bind: String,
    pub worker_port: u16,
    pub worker_proxy: String,
    pub body_limit: u64,
    pub install_ca: Option<Option<PathBuf>>,
    pub export_ca: Option<PathBuf>,
    pub init_ca: bool,
    pub ca_dir: Option<PathBuf>,
}

const BOOLEANS: &[(&str, &str, bool)] = &[
    ("record", "no-record", true),
    ("cache", "no-cache", true),
    ("replay", "no-replay", true),
    ("public-only", "no-public-only", false),
    ("cache-respect-headers", "no-cache-respect-headers", false),
    ("verbose", "no-verbose", false),
];

fn default_data() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_default();
    if cfg!(target_os = "macos") {
        home.join("Library/Application Support/archivebox-proxy")
    } else {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"))
            .join("archivebox-proxy")
    }
}

fn absolute(path: &Path) -> Result<PathBuf> {
    let path = if path == Path::new("~") || path.starts_with("~/") {
        PathBuf::from(std::env::var_os("HOME").context("HOME is not set")?)
            .join(path.strip_prefix("~")?)
    } else {
        path.to_owned()
    };
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    };
    // Resolve existing ancestors (including symlinks) without requiring a new
    // --data directory to exist, so exporting a missing CA creates nothing.
    let mut resolved = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            value => {
                resolved.push(value.as_os_str());
                if let Ok(canonical) = fs::canonicalize(&resolved) {
                    resolved = canonical;
                }
            }
        }
    }
    Ok(resolved)
}

pub fn address(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn argv(value: &str) -> Result<Vec<String>> {
    let command: Vec<String> = serde_json::from_str(value)
        .context("expected a nonempty JSON array of command arguments")?;
    if command.is_empty() || command.iter().any(|arg| arg.contains('\0')) {
        bail!("expected a nonempty JSON array of command arguments");
    }
    if command[0].is_empty() {
        bail!("command executable cannot be empty");
    }
    Ok(command)
}

fn help(name: &str) -> &'static str {
    match name {
        "bind" => "Listen on this address (default: 127.0.0.1)",
        "port" => "Listen on this port (default: 8080)",
        "target" => "Upstream URL for --reverse, or HOST:PORT for --udp",
        "upstream-proxy" => {
            "Forward outbound HTTP requests through an HTTP CONNECT or SOCKS5 proxy"
        }
        "upstream-tls" => "Upstream TLS trust (default, default+ca:PATH or ca-only:PATH)",
        "wireguard-endpoint" => "Address your WireGuard client connects to",
        "dns-upstream" => "DNS resolver (default: 1.1.1.1:53)",
        "archivebox-dir" => "Capture visits in this initialized ArchiveBox collection",
        "persona" => "Use this ArchiveBox persona for captures",
        "archive" => "Replay from this collection (default: the capture collection)",
        "record" => "Record navigations and run configured capture hooks (default: enabled)",
        "data" => "Store cache, certificates and logs here (default: your user data directory)",
        "cache-gb" => "Maximum disk cache size (default: 50 GiB)",
        "cache" => "Read and populate the response cache (default: enabled)",
        "replay" => "Replay responses from the ArchiveBox collection (default: enabled)",
        "policy" => "Response lookup policy (default: auto)",
        "worker-policy" => "Lookup policy for the capture listener (default: same as --policy)",
        "public-only" => "Reject private IP literals, local hostnames, and non-web ports",
        "cache-respect-headers" => "Honor origin cache restrictions and expiring credentials",
        "cache-ttl" => "Minimum cache retention (default: 86400 seconds)",
        "cache-key-headers" => {
            "Comma-separated request headers included in cache keys; '*' matches all end-to-end headers. Requests outside cache_key_headers_filter match all non-ignored headers (default: range,accept-encoding,content-type)"
        }
        "cache-exclude" => "Bypass caching for URLs matching this regular expression",
        "rules" => {
            "Load Proxelar routing rules, cache_filter, cache_key_headers_filter, cache_ignore_headers, cache_ignore_cookies, cache_ignore_cookies_filter, cache_share_identity_filter, cache_respect_headers_filter and cache_strip_set_cookie_filter from JSON"
        }
        "worker-bind" => "Capture listener address (default: 127.0.0.1)",
        "worker-port" => "Capture listener port (default: 8082)",
        "worker-proxy" => "Capture proxy URL reachable by hook processes",
        "body-limit" => "Maximum captured response size (default: 64 MiB)",
        "verbose" => "Show request and connection logs",
        "interface" => "Display traffic using terminal or tui (default: terminal)",
        "exec" => "Run a command using the capture proxy and trusted certificates.",
        _ => "",
    }
}

impl Args {
    pub fn parse_checked() -> Result<Self> {
        let mut parser = Command::new("archivebox-proxy")
            .about("Browse through a caching proxy and archive your visits with ArchiveBox.")
            .override_usage("archivebox-proxy [--http | --socks | --wireguard | --dns | --reverse | --udp] [options]")
            .args_override_self(true)
            .arg(Arg::new("version").long("version").action(ArgAction::SetTrue))
            .arg(Arg::new("install-ca").long("install-ca").num_args(0..=1).default_missing_value("").value_name("FILE")
                .help("Trust FILE or initialize and trust this proxy's CA, then exit"))
            .arg(Arg::new("export-ca").long("export-ca").num_args(0..=1).default_missing_value("-").value_name("FILE")
                .help("Export the existing CA certificate to FILE or stdout and exit"))
            .group(ArgGroup::new("certificates").args(["install-ca", "export-ca"]))
            .arg(Arg::new("init-ca").long("init-ca").hide(true).action(ArgAction::SetTrue))
            .arg(Arg::new("ca-dir").long("ca-dir").hide(true))
            .arg(Arg::new("hook").long("hook").action(ArgAction::Append)
                .help("Run an additional navigation hook (JSON argument array)"));
        for (flag, help) in [
            ("http", "HTTP and HTTPS proxy (default)"),
            ("socks", "SOCKS5 proxy"),
            (
                "wireguard",
                "WireGuard tunnel with an importable client configuration",
            ),
            ("dns", "DNS proxy"),
            ("reverse", "Reverse proxy to --target URL"),
            ("udp", "UDP proxy to --target HOST:PORT"),
        ] {
            parser = parser.arg(
                Arg::new(flag)
                    .long(flag)
                    .action(ArgAction::SetTrue)
                    .help(help),
            );
        }
        parser = parser.group(ArgGroup::new("transport").args([
            "http",
            "socks",
            "wireguard",
            "dns",
            "reverse",
            "udp",
            "mode",
        ]));
        // Defaults are applied after Clap resolves CLI overrides. In particular,
        // --no-record must override even an invalid PROXY_RECORD value.
        let defaults: Vec<(&str, Option<String>)> = [
            ("interface", Some("terminal".into())),
            ("mode", Some("forward".into())),
            ("bind", Some("127.0.0.1".into())),
            ("port", Some("8080".into())),
            ("target", None),
            ("upstream-proxy", None),
            ("upstream-tls", Some("default".into())),
            ("wireguard-endpoint", None),
            ("dns-upstream", Some("1.1.1.1:53".into())),
            ("archivebox-dir", None),
            ("persona", None),
            ("archive", None),
            ("data", Some(default_data().to_string_lossy().into_owned())),
            ("cache-gb", Some("50".into())),
            ("policy", Some("auto".into())),
            ("worker-policy", None),
            ("cache-ttl", Some("86400".into())),
            (
                "cache-key-headers",
                Some("range,accept-encoding,content-type".into()),
            ),
            ("cache-exclude", None),
            ("rules", None),
            ("exec", None),
            ("archivebox-command", Some("[\"archivebox\"]".into())),
            ("engine", None),
            ("worker-bind", Some("127.0.0.1".into())),
            ("worker-port", Some("8082".into())),
            ("worker-proxy", None),
            ("body-limit", Some("67108864".into())),
        ]
        .into_iter()
        .chain(
            BOOLEANS
                .iter()
                .map(|(name, _, value)| (*name, Some(value.to_string()))),
        )
        .map(|(name, default)| {
            let key = format!("PROXY_{}", name.replace('-', "_").to_uppercase());
            let inherited = std::env::var(&key)
                .ok()
                .or_else(|| match name {
                    "archivebox-dir" => std::env::var("ARCHIVEBOX_DATA").ok(),
                    "wireguard-endpoint" => std::env::var("WIREGUARD_ENDPOINT").ok(),
                    _ => None,
                })
                .filter(|value| {
                    !value.is_empty()
                        || matches!(
                            name,
                            "record" | "cache" | "replay" | "verbose" | "cache-key-headers"
                        )
                });
            (name, inherited.or(default))
        })
        .collect();
        for (name, negative, _) in BOOLEANS {
            parser = parser
                .arg(
                    Arg::new(*name)
                        .long(*name)
                        .help(help(name))
                        .action(ArgAction::SetTrue)
                        .overrides_with(*negative),
                )
                .arg(
                    Arg::new(*negative)
                        .long(*negative)
                        .action(ArgAction::SetTrue)
                        .overrides_with(*name),
                );
        }
        for (name, _) in &defaults {
            if BOOLEANS.iter().any(|(boolean, _, _)| boolean == name) {
                continue;
            }
            let mut arg = Arg::new(*name).long(*name).help(help(name));
            if *name == "archivebox-dir" {
                arg = arg.alias("archivebox");
            }
            if matches!(*name, "mode" | "engine" | "archivebox-command") {
                arg = arg.hide(true);
            }
            parser = parser.arg(arg);
        }
        let matches = parser.get_matches();
        if matches.get_flag("version") {
            println!("ArchiveBox Proxy {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        let value = |name: &str| -> Option<String> {
            if let Some((_, negative, _)) = BOOLEANS.iter().find(|(boolean, _, _)| *boolean == name)
            {
                if matches.get_flag(name) {
                    return Some("true".into());
                }
                if matches.get_flag(negative) {
                    return Some("false".into());
                }
                return defaults
                    .iter()
                    .find(|(key, _)| *key == name)
                    .and_then(|(_, value)| value.clone());
            }
            matches.get_one::<String>(name).cloned().or_else(|| {
                defaults
                    .iter()
                    .find(|(key, _)| *key == name)
                    .and_then(|(_, value)| value.clone())
            })
        };
        let required = |name: &str| value(name).with_context(|| format!("Missing {name}"));
        let boolean = |name: &str| -> Result<bool> {
            match required(name)?.to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" | "on" => Ok(true),
                "false" | "0" | "no" | "off" => Ok(false),
                _ => clap::Error::raw(
                    clap::error::ErrorKind::InvalidValue,
                    format!(
                        "PROXY_{} must be true or false",
                        name.replace('-', "_").to_uppercase()
                    ),
                )
                .exit(),
            }
        };
        let mut mode = required("mode")?;
        for (flag, name) in [
            ("http", "forward"),
            ("socks", "socks5"),
            ("wireguard", "wireguard"),
            ("dns", "dns"),
            ("reverse", "reverse"),
            ("udp", "udp"),
        ] {
            if matches.get_flag(flag) {
                mode = name.into();
            }
        }
        let data = absolute(Path::new(&required("data")?))?;
        let install_ca = matches
            .get_one::<String>("install-ca")
            .map(|path| {
                if path.is_empty() {
                    Ok(None)
                } else {
                    absolute(Path::new(path)).map(Some)
                }
            })
            .transpose()?;
        let export_ca = matches
            .get_one::<String>("export-ca")
            .cloned()
            .or_else(|| {
                std::env::var("PROXY_EXPORT_CA")
                    .ok()
                    .filter(|v| !v.is_empty())
            })
            .map(PathBuf::from);
        let init_ca = matches.get_flag("init-ca");
        let early = install_ca.is_some() || export_ca.is_some() || init_ca;
        // Deserialize Proxelar's own routing type so new upstream actions pass
        // through unchanged. The disk cache consumes the sibling filter.
        let rules = if let Some(path) = value("rules").filter(|_| !early && value("exec").is_none())
        {
            let file = fs::File::open(&path).with_context(|| format!("--rules {path}"))?;
            let rules: RulesFile =
                serde_json::from_reader(file).with_context(|| format!("--rules {path}"))?;
            rules
                .routes
                .validate()
                .with_context(|| format!("--rules {path}"))?;
            rules
        } else {
            RulesFile::default()
        };
        let archivebox_dir = value("archivebox-dir")
            .map(|path| absolute(Path::new(&path)))
            .transpose()?;
        let archive = value("archive")
            .map(|path| absolute(Path::new(&path)))
            .transpose()?
            .or_else(|| archivebox_dir.clone());
        let policy = required("policy")?;
        let worker_policy = value("worker-policy").unwrap_or_else(|| policy.clone());
        let hook = if early {
            Vec::new()
        } else if let Some(commands) = matches.get_many::<String>("hook") {
            commands
                .map(|command| argv(command))
                .collect::<Result<Vec<_>>>()?
        } else if let Some(command) = std::env::var("PROXY_HOOK").ok().filter(|v| !v.is_empty()) {
            vec![argv(&command).context("PROXY_HOOK")?]
        } else {
            Vec::new()
        };
        let mut args = Self {
            interface: required("interface")?,
            mode,
            bind: required("bind")?,
            port: required("port")?.parse()?,
            target: value("target"),
            upstream_proxy: value("upstream-proxy")
                .map(|s| s.parse().map_err(anyhow::Error::msg))
                .transpose()
                .context("--upstream-proxy")?,
            upstream_tls: required("upstream-tls")?
                .parse()
                .map_err(anyhow::Error::msg)
                .context("--upstream-tls")?,
            wireguard_endpoint: value("wireguard-endpoint"),
            dns_upstream: required("dns-upstream")?,
            data,
            archivebox_dir,
            archive,
            persona: value("persona"),
            record: early || boolean("record")?,
            cache: early || boolean("cache")?,
            replay: early || boolean("replay")?,
            public_only: !early && boolean("public-only")?,
            cache_respect_headers: !early && boolean("cache-respect-headers")?,
            verbose: !early && boolean("verbose")?,
            policy,
            worker_policy,
            cache_gb: required("cache-gb")?.parse()?,
            cache_ttl: required("cache-ttl")?.parse()?,
            cache_key_headers: required("cache-key-headers")?,
            cache_exclude: value("cache-exclude")
                .map(|pattern| regex::Regex::new(&pattern))
                .transpose()?,
            route_rules: (!rules.routes.rules.is_empty()).then(|| Arc::new(rules.routes)),
            cache_filter: rules
                .cache_filter
                .map(|expression| FlowFilter::parse_http_metadata(&expression))
                .transpose()
                .context("--rules cache_filter")?,
            cache_key_headers_filter: rules
                .cache_key_headers_filter
                .map(|expression| FlowFilter::parse_http_metadata(&expression))
                .transpose()
                .context("--rules cache_key_headers_filter")?,
            cache_ignore_headers: rules.cache_ignore_headers,
            cache_ignore_cookies: rules.cache_ignore_cookies,
            cache_ignore_cookies_filter: rules
                .cache_ignore_cookies_filter
                .map(|expression| FlowFilter::parse_http_metadata(&expression))
                .transpose()
                .context("--rules cache_ignore_cookies_filter")?,
            cache_share_identity_filter: rules
                .cache_share_identity_filter
                .map(|expression| FlowFilter::parse_http_metadata(&expression))
                .transpose()
                .context("--rules cache_share_identity_filter")?,
            cache_respect_headers_filter: rules
                .cache_respect_headers_filter
                .map(|expression| FlowFilter::parse_http_metadata(&expression))
                .transpose()
                .context("--rules cache_respect_headers_filter")?,
            cache_strip_set_cookie_filter: rules
                .cache_strip_set_cookie_filter
                .map(|expression| FlowFilter::parse_http_metadata(&expression))
                .transpose()
                .context("--rules cache_strip_set_cookie_filter")?,
            hook,
            exec: value("exec")
                .map(|command| argv(&command))
                .transpose()?
                .unwrap_or_default(),
            archivebox_command: argv(&required("archivebox-command")?)?,
            worker_bind: required("worker-bind")?,
            worker_port: required("worker-port")?.parse()?,
            worker_proxy: value("worker-proxy").unwrap_or_default(),
            body_limit: required("body-limit")?.parse()?,
            install_ca,
            export_ca,
            init_ca,
            ca_dir: matches
                .get_one::<String>("ca-dir")
                .map(|path| absolute(Path::new(path)))
                .transpose()?,
        };
        anyhow::ensure!(
            !matches!(args.upstream_tls, UpstreamTlsConfig::Insecure),
            "--upstream-tls requires a trusted CA"
        );
        if early {
            return Ok(args);
        }
        anyhow::ensure!(
            ["terminal", "tui"].contains(&args.interface.as_str()),
            "--interface must be terminal or tui"
        );
        if !["forward", "socks5", "wireguard", "dns", "reverse", "udp"]
            .contains(&args.mode.as_str())
        {
            clap::Error::raw(
                clap::error::ErrorKind::InvalidValue,
                "PROXY_MODE must be one of: forward, socks5, wireguard, dns, reverse, udp",
            )
            .exit();
        }
        for (name, policy) in [
            ("POLICY", &args.policy),
            ("WORKER_POLICY", &args.worker_policy),
        ] {
            if !["auto", "record", "replay", "offline"].contains(&policy.as_str()) {
                clap::Error::raw(
                    clap::error::ErrorKind::InvalidValue,
                    format!("PROXY_{name} must be one of: auto, record, replay, offline"),
                )
                .exit();
            }
        }
        if args.body_limit == 0
            || args.cache_gb <= 0.0
            || !args.cache_gb.is_finite()
            || args.port == 0
            || args.worker_port == 0
        {
            bail!("Use positive cache limits and ports between 1 and 65535");
        }
        if args.port == args.worker_port && args.bind == args.worker_bind {
            bail!("Use distinct visitor and worker listener addresses");
        }
        if matches!(args.mode.as_str(), "reverse" | "udp")
            && args.target.as_deref().is_none_or(str::is_empty)
        {
            bail!("--target is required for reverse and UDP modes");
        }
        if args.mode == "wireguard" && args.wireguard_endpoint.is_none() {
            if matches!(args.bind.as_str(), "0.0.0.0" | "::") {
                bail!("Set --wireguard-endpoint HOST:PORT so clients can reach this proxy");
            }
            args.wireguard_endpoint = Some(address(&args.bind, args.port));
        }
        if args.persona.is_some() && args.archivebox_dir.is_none() {
            bail!("--persona requires --archivebox DIRECTORY");
        }
        if args.exec.is_empty()
            && args.record
            && let Some(directory) = &args.archivebox_dir
            && !directory.join("index.sqlite3").is_file()
        {
            bail!("--archivebox-dir must be an initialized ArchiveBox collection");
        }
        if args.worker_proxy.is_empty() {
            let host = match args.worker_bind.as_str() {
                "0.0.0.0" => "127.0.0.1",
                "::" => "::1",
                host => host,
            };
            args.worker_proxy = format!("http://{}", address(host, args.worker_port));
        }
        let proxy = url::Url::parse(&args.worker_proxy)
            .context("--worker-proxy must be an HTTP proxy URL without credentials or a path")?;
        if proxy.scheme() != "http"
            || proxy.host_str().is_none()
            || !proxy.username().is_empty()
            || proxy.password().is_some()
            || proxy.port() == Some(0)
            || !matches!(proxy.path(), "" | "/")
            || proxy.query().is_some()
            || proxy.fragment().is_some()
            || proxy.authority().contains('@')
        {
            bail!("--worker-proxy must be an HTTP proxy URL without credentials or a path");
        }
        Ok(args)
    }
}

pub fn certificates(args: &Args) -> Result<bool> {
    if let Some(destination) = &args.export_ca {
        let certificate = args.data.join("ca/proxelar-ca.pem");
        let pem = fs::read(&certificate).with_context(|| format!("Certificate not found: {}\nStart ArchiveBox Proxy and wait for 'ArchiveBox Proxy is ready'.", certificate.display()))?;
        if destination == Path::new("-") {
            std::io::stdout().write_all(&pem)?;
        } else {
            fs::write(absolute(destination)?, pem).context("Could not export certificate")?;
        }
        return Ok(true);
    }
    if args.install_ca.is_none() && !args.init_ca {
        return Ok(false);
    }
    let certificate = if let Some(Some(path)) = &args.install_ca {
        path.clone()
    } else {
        fs::create_dir_all(&args.data)?;
        fs::set_permissions(&args.data, fs::Permissions::from_mode(0o700))?;
        let directory = args.ca_dir.clone().unwrap_or_else(|| args.data.join("ca"));
        proxyapi::ca::Ssl::load_or_generate(&directory)?;
        directory.join("proxelar-ca.pem")
    };
    if args.init_ca {
        return Ok(true);
    }
    println!("Installing the proxy certificate authority...");
    let profiles = crate::trust::install_ca(&certificate)?;
    println!(
        "Certificate installed and trusted.\nCertificate: {}",
        certificate.display()
    );
    if profiles != 0 {
        println!("Browser certificate databases updated: {profiles}");
    }
    Ok(true)
}

fn quote(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_@%+=:,./-".contains(&c))
    {
        value.into()
    } else {
        format!("'{}'", value.replace('\'', "'\"'\"'"))
    }
}

pub fn startup(args: &Args, proxy: &str, ca_dir: &Path) {
    let endpoint = address(&args.bind, args.port);
    let (label, scheme) = match args.mode.as_str() {
        "forward" => ("HTTP proxy", "http"),
        "socks5" => ("SOCKS5 proxy", "socks5h"),
        "wireguard" => ("WireGuard", "wireguard"),
        "dns" => ("DNS proxy", "dns"),
        "udp" => ("UDP proxy", "udp"),
        _ => (
            "Reverse proxy",
            args.target
                .as_deref()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or(""),
        ),
    };
    let mut lines = vec![
        String::new(),
        "ArchiveBox Proxy is ready".into(),
        String::new(),
        format!("  {label}: {scheme}://{endpoint}"),
        format!("  Data: {}", args.data.display()),
        format!("  Logs: {}", args.data.join("proxy.log").display()),
    ];
    if !matches!(args.mode.as_str(), "dns" | "udp") {
        lines.push(format!(
            "  Certificate: {}",
            ca_dir.join("proxelar-ca.pem").display()
        ));
    }
    if args.mode == "wireguard" {
        lines.push(format!(
            "  Client configuration: {}",
            ca_dir.join("proxelar-wg.conf").display()
        ));
        lines.push(format!(
            "  Endpoint: {}",
            args.wireguard_endpoint.as_deref().unwrap_or("")
        ));
    }
    if args.record
        && let Some(directory) = &args.archivebox_dir
    {
        lines.push(format!("  ArchiveBox: {}", directory.display()));
        if let Some(persona) = &args.persona {
            lines.push(format!("  Persona: {persona}"));
        }
        lines.push(format!("  Capture proxy: {proxy}"));
    }
    if args.replay
        && let Some(directory) = &args.archive
    {
        lines.push(format!("  Archive replay: {}", directory.display()));
    }
    lines.push(String::new());
    lines.push(match args.mode.as_str() {
        "forward" => format!("Set your browser's HTTP and HTTPS proxy to {endpoint}."),
        "socks5" => format!("Set your browser's SOCKS5 proxy to {endpoint}."),
        "wireguard" => {
            "Import the client configuration in WireGuard and activate the tunnel.".into()
        }
        "dns" => format!(
            "Send DNS queries to {endpoint} (upstream: {}).",
            args.dns_upstream
        ),
        _ => format!(
            "Requests are forwarded to {}.",
            args.target.as_deref().unwrap_or("")
        ),
    });
    if !matches!(args.mode.as_str(), "dns" | "udp") {
        let mut command = "archivebox-proxy --install-ca".to_owned();
        if absolute(&default_data()).is_ok_and(|default| args.data != default) {
            command.push_str(&format!(" --data {}", quote(&args.data.to_string_lossy())));
        }
        lines.push(format!("Trust HTTPS certificates: {command}"));
    }
    println!("{}\n", lines.join("\n"));
}
