//! Persistent response cache. Bodies are immutable files; only metadata is kept in SQLite.
use anyhow::{Context, Result, bail};
use jiff::{civil::DateTime, fmt::temporal::Pieces, tz::TimeZone};
use proxyapi_models::{HeaderBlock, ProxiedRequest};
use regex::Regex;
use rusqlite::{Connection, OptionalExtension, params, types::ToSqlOutput};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, TryLockError},
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tempfile::NamedTempFile;

pub const DAY: f64 = 86400.0;
const CHUNK: usize = 128 * 1024;
const DIGEST_PREFIX_LEN: usize = 5;
const MAX_ROWS: usize = 2_097_152;
const HOP: &[&str] = &[
    "connection",
    "proxy-connection",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "keep-alive",
    "transfer-encoding",
    "upgrade",
    "trailer",
];

pub enum Payload<'a> {
    Capture(&'a mut File),
    Archive(&'a mut File),
}

pub struct Replay {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub size: u64,
    pub file: File,
}

// Keep only the columns used for eviction. A full scan also reads pages
// containing gigabytes of HTTP headers, even if SQLite never returns them.
struct PruneRows {
    version: i64,
    rows: Vec<(i64, [u8; 32], u64, Option<f64>)>,
    changed: HashSet<i64>,
}

pub struct Cache {
    pub root: PathBuf,
    pub db: Mutex<Connection>,
    reader: Mutex<Connection>,
    pub blobs: PathBuf,
    max_bytes: u64,
    ttl: f64,
    respect_headers: bool,
    files: Mutex<Option<Vec<u64>>>,
    prune_rows: Mutex<Option<PruneRows>>,
    used: Mutex<HashMap<String, f64>>,
    bytes: AtomicU64,
    bodies: AtomicU64,
}

pub fn epoch() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

/// Existing Python rows represent raw header octets as Latin-1 code points.
/// UTF-8 decoding here would change both cache identity and opaque replay headers.
pub fn headers(block: &HeaderBlock) -> Vec<(String, String)> {
    block
        .iter()
        .map(|h| (latin1(h.name()), latin1(h.value())))
        .collect()
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|b| char::from(*b)).collect()
}

fn python_string(value: &str, out: &mut String) {
    use std::fmt::Write;
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ' '..='~' => out.push(c),
            _ => {
                let mut units = [0; 2];
                for unit in c.encode_utf16(&mut units) {
                    write!(out, "\\u{unit:04x}").unwrap();
                }
            }
        }
    }
    out.push('"');
}

#[derive(Clone)]
pub struct CacheKeys {
    exact: String,
    pub respect_headers: bool,
    identity: Option<String>,
}

fn unencoded(fields: &[(String, String)]) -> bool {
    fields.iter().all(|(name, value)| {
        !name.eq_ignore_ascii_case("content-encoding")
            || value.trim().eq_ignore_ascii_case("identity")
    })
}

impl CacheKeys {
    // Until the upstream answers we don't know whether two clients need
    // different encodings. Let the first finish, then recheck compatibility.
    pub fn pending(&self) -> &str {
        self.identity.as_deref().unwrap_or(&self.exact)
    }

    pub fn storage(&self, fields: &[(String, String)]) -> &str {
        if unencoded(fields) {
            self.pending()
        } else {
            &self.exact
        }
    }

    pub fn lookup(&self, cache: &Cache, historical: bool, method: &str) -> Result<Option<Replay>> {
        let respect_headers = self.respect_headers;
        let hit = cache.get_with_policy(&self.exact, historical, method, respect_headers)?;
        if hit.is_some() {
            return Ok(hit);
        }
        let Some(identity) = &self.identity else {
            return Ok(None);
        };
        // Old rows or an origin ignoring Accept-Encoding may have returned an
        // encoded body even for identity. Never share those across encodings.
        Ok(cache
            .get_with_policy(identity, historical, method, respect_headers)?
            .filter(|hit| unencoded(&hit.headers)))
    }
}

pub fn ignored_cookie(pair: &str, ignored: &[String]) -> bool {
    pair.split_once('=')
        .is_some_and(|(name, _)| ignored.iter().any(|key| key == name.trim()))
}

pub fn fingerprint(request: &ProxiedRequest, key_headers: &str, respect_headers: bool) -> String {
    cache_keys(request, key_headers, respect_headers, &[], &[], false).exact
}

pub fn cache_keys(
    request: &ProxiedRequest,
    key_headers: &str,
    respect_headers: bool,
    ignored_headers: &[String],
    ignored_cookies: &[String],
    share_identity: bool,
) -> CacheKeys {
    let mut fields = headers(request.headers());
    // Only edit our copy. The server must still see the original cookies and
    // request priority. Cookie names are case-sensitive, header names aren't.
    fields.retain_mut(|(name, value)| {
        if ignored_headers.iter().any(|h| name.eq_ignore_ascii_case(h)) {
            return false;
        }
        if !ignored_cookies.is_empty()
            && name.eq_ignore_ascii_case("cookie")
            && value
                .split(';')
                .any(|pair| ignored_cookie(pair, ignored_cookies))
        {
            *value = value
                .split(';')
                .map(str::trim)
                .filter(|pair| !ignored_cookie(pair, ignored_cookies))
                .collect::<Vec<_>>()
                .join("; ");
            return !value.is_empty();
        }
        true
    });
    if !respect_headers && matches!(request.method().as_str(), "GET" | "HEAD") {
        // A client's local cache must not select a newer origin response while
        // cold clients still receive the saved one. Force-cache serves the same
        // complete representation whether or not the client asks to revalidate.
        // Keep Range/If-Range and write preconditions in the request identity.
        fields.retain(|(name, _)| {
            !name.eq_ignore_ascii_case("if-none-match")
                && !name.eq_ignore_ascii_case("if-modified-since")
        });
    }
    if !fields.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        fields.push((
            "host".into(),
            request.uri().authority().map_or("", |a| a.as_str()).into(),
        ));
    }
    let mut out = String::from("[");
    python_string(request.method().as_str(), &mut out);
    out.push_str(", ");
    let uri = request.uri().to_string();
    python_string(uri.split('#').next().unwrap_or(&uri), &mut out);
    out.push_str(", ");
    python_string(&hex::encode(Sha256::digest(request.body())), &mut out);
    // Share the serialized method, URL and body digest across encodings.
    // Range offsets may refer to encoded bytes, so never combine ranges.
    let identity = if share_identity && matches!(request.method().as_str(), "GET" | "HEAD")
        && !request.headers().contains_key("range") && !request.headers().contains_key("if-range")
        && (key_headers == "*" || key_headers.split(',').any(|h| h.trim().eq_ignore_ascii_case("accept-encoding")))
        // Quality weights can reject identity explicitly or via a wildcard.
        // Leave those negotiations to the exact request key.
        && !fields.iter().any(|(name, value)| name.eq_ignore_ascii_case("accept-encoding")
            && (value.contains(';') || value.eq_ignore_ascii_case("identity")))
    {
        let mut shared = fields.clone();
        shared.retain(|(name, _)| !name.eq_ignore_ascii_case("accept-encoding"));
        shared.push(("accept-encoding".into(), "identity".into()));
        Some(fingerprint_headers(out.clone(), key_headers, shared))
    } else {
        None
    };
    CacheKeys {
        exact: fingerprint_headers(out, key_headers, fields),
        respect_headers,
        identity,
    }
}

/// Keep Python's ensure_ascii=True and default separator spaces exactly: changing
/// the JSON encoding would make every existing persistent cache entry a miss.
fn fingerprint_headers(
    mut out: String,
    key_headers: &str,
    fields: Vec<(String, String)>,
) -> String {
    if key_headers == "*" {
        let mut omitted: HashSet<String> = HOP.iter().map(|s| (*s).into()).collect();
        omitted.extend(["content-length", "cache-control", "pragma"].map(String::from));
        for (name, value) in &fields {
            if name.eq_ignore_ascii_case("connection") {
                omitted.extend(value.split(',').map(|v| v.trim().to_ascii_lowercase()));
            }
        }
        let mut fields: Vec<_> = fields
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .filter(|(k, _)| !omitted.contains(k))
            .collect();
        // Stable sorting preserves duplicate field order, especially Cookie.
        fields.sort_by(|a, b| a.0.cmp(&b.0));
        out.push_str(", [");
        for (i, (name, value)) in fields.iter().enumerate() {
            if i != 0 {
                out.push_str(", ");
            }
            out.push('[');
            python_string(name, &mut out);
            out.push_str(", ");
            python_string(value, &mut out);
            out.push(']');
        }
        out.push(']');
    } else {
        let fields: HashMap<_, _> = fields
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect();
        for name in key_headers
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            out.push_str(", ");
            python_string(
                fields
                    .get(&name.to_ascii_lowercase())
                    .map_or("", String::as_str),
                &mut out,
            );
        }
    }
    out.push(']');
    hex::encode(Sha256::digest(out.as_bytes()))
}

pub fn response_headers(
    fields: &[(String, String)],
    length: u64,
    method: &str,
    status: u16,
) -> Vec<(String, String)> {
    let mut omitted: HashSet<String> = HOP.iter().map(|s| (*s).into()).collect();
    omitted.insert("content-length".into());
    for (name, value) in fields {
        if name.eq_ignore_ascii_case("connection") {
            omitted.extend(value.split(',').map(|v| v.trim().to_ascii_lowercase()));
        }
    }
    let mut result: Vec<_> = fields
        .iter()
        .filter(|(k, _)| !k.starts_with(':') && !omitted.contains(&k.to_ascii_lowercase()))
        .cloned()
        .collect();
    if status != 204 {
        if method == "HEAD" {
            result.extend(
                fields
                    .iter()
                    .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .cloned(),
            );
        } else {
            result.push(("Content-Length".into(), length.to_string()));
        }
    }
    result
}

pub fn complete_response(
    status: u16,
    fields: &[(String, String)],
    size: u64,
    method: &str,
) -> bool {
    if method == "HEAD" || matches!(status, 204 | 205 | 304) {
        return size == 0;
    }
    static RANGE: OnceLock<Regex> = OnceLock::new();
    let range = RANGE.get_or_init(|| Regex::new(r"(?i)^bytes (\d+)-(\d+)/(\d+|\*)$").unwrap());
    for (name, value) in fields {
        if name.eq_ignore_ascii_case("content-length") {
            if value.split(',').any(|s| {
                s.trim().parse::<u64>().ok() != Some(size)
                    || !s.trim().bytes().all(|b| b.is_ascii_digit())
            }) {
                return false;
            }
        } else if name.eq_ignore_ascii_case("content-range") && status == 206 {
            let Some(c) = range.captures(value) else {
                return false;
            };
            let (Ok(start), Ok(end)) = (c[1].parse::<u64>(), c[2].parse::<u64>()) else {
                return false;
            };
            if end < start || end.checked_sub(start).and_then(|n| n.checked_add(1)) != Some(size) {
                return false;
            }
            if &c[3] != "*" && c[3].parse::<u64>().map_or(true, |total| end >= total) {
                return false;
            }
        }
    }
    true
}

fn http_date(value: &str) -> Option<f64> {
    let date = httpdate::parse_http_date(value).ok()?;
    Some(match date.duration_since(UNIX_EPOCH) {
        Ok(value) => value.as_secs_f64(),
        Err(value) => -value.duration().as_secs_f64(),
    })
}

fn cache_restricted(fields: &[(String, String)]) -> bool {
    fields.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("set-cookie")
            || name.eq_ignore_ascii_case("vary") && value.split(',').any(|v| v.trim() == "*")
            || name.eq_ignore_ascii_case("cache-control")
                && value.split(',').any(|directive| {
                    matches!(
                        directive
                            .split('=')
                            .next()
                            .unwrap_or("")
                            .trim()
                            .to_ascii_lowercase()
                            .as_str(),
                        "no-store" | "no-cache" | "private"
                    )
                })
    })
}

pub fn expiry(
    fields: &[(String, String)],
    now: f64,
    minimum: f64,
    respect_headers: bool,
    status: u16,
) -> f64 {
    let hs: HashMap<_, _> = fields
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.as_str()))
        .collect();
    let cc = fields
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("cache-control"))
        .map(|(_, v)| v.as_str())
        .collect::<Vec<_>>()
        .join(",");
    static AGES: OnceLock<Regex> = OnceLock::new();
    static SHARED: OnceLock<Regex> = OnceLock::new();
    let ages: Vec<f64> = AGES
        .get_or_init(|| Regex::new(r#"(?i)(?:^|[,\s])(?:s-maxage|max-age)\s*=\s*"?(\d+)"#).unwrap())
        .captures_iter(&cc)
        .filter_map(|c| c[1].parse().ok())
        .collect();
    let age = hs
        .get("age")
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0);
    let mut lifetime = ages.iter().copied().fold(0.0, f64::max) - age;
    if let Some(expires) = hs.get("expires").and_then(|v| http_date(v)) {
        lifetime = lifetime.max(expires - now);
    }
    let mut expires = now + minimum.max(lifetime);
    if respect_headers {
        // Identical anonymous requests can create different sessions. Request
        // header keys cannot safely share a response that assigns a new cookie.
        if cache_restricted(fields) {
            return now;
        }
        let shared: Vec<f64> = SHARED
            .get_or_init(|| Regex::new(r#"(?i)(?:^|[,\s])s-maxage\s*=\s*"?(\d+)"#).unwrap())
            .captures_iter(&cc)
            .filter_map(|c| c[1].parse().ok())
            .collect();
        let strict = if shared.is_empty() { &ages } else { &shared };
        if strict.iter().any(|age| *age != strict[0]) {
            return now;
        }
        if let Some(seconds) = strict.first() {
            let age = hs
                .get("date")
                .and_then(|v| http_date(v))
                .map_or(age, |date| age.max(now - date));
            expires = now + (seconds - age).max(0.0);
        } else if hs.contains_key("expires") {
            expires = now + lifetime.max(0.0);
        }
        if let Some(value) = hs.get("x-xet-token-expiration") {
            if value.is_empty() || value.len() > 12 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return now;
            }
            expires = expires.min(value.parse::<f64>().unwrap_or(now));
        }
    }
    if respect_headers {
        expires = expires.min(redirect_expiry(fields, now, status));
    }
    expires
}

/// A signed URL can expire while its cached response remains usable. Keep its
/// credential deadline separate from the lifetime of saved response bytes.
pub fn redirect_expiry(fields: &[(String, String)], now: f64, status: u16) -> f64 {
    let mut expires = f64::INFINITY;
    if (300..400).contains(&status)
        && let Some((_, location)) = fields
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("location"))
    {
        let query = location
            .split_once('?')
            .map_or("", |(_, q)| q.split('#').next().unwrap_or(""));
        let query: HashMap<_, _> = url::form_urlencoded::parse(query.as_bytes())
            .filter(|(_, v)| !v.is_empty())
            .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
            .collect();
        if query.contains_key("sig") {
            let Some(nanos) = query.get("se").and_then(|v| {
                // Timestamp reserves space for timezone offsets at year 9999;
                // civil arithmetic accepts Python's full ISO datetime range.
                let date = Pieces::parse(v).ok()?;
                let offset = date.to_numeric_offset()?.seconds() as i128;
                let civil = date.date().to_datetime(date.time()?);
                let epoch = jiff::civil::date(1970, 1, 1).at(0, 0, 0, 0);
                Some(civil.duration_since(epoch).as_nanos() - offset * 1_000_000_000)
            }) else {
                return now;
            };
            // Python's datetime truncates ISO fractions to microseconds. Casting
            // an epoch-sized nanosecond integer first rounded some deadlines up
            // by one float ULP, extending signed credentials past their expiry.
            let micros = nanos.div_euclid(1000);
            let seconds = if micros.unsigned_abs() <= (1u128 << 53) {
                micros as f64 / 1e6
            } else {
                // Far-future dates exceed exact f64 integer microseconds. Split
                // whole and fractional seconds before conversion in that case.
                (micros / 1_000_000) as f64 + (micros % 1_000_000) as f64 / 1e6
            };
            expires = expires.min(seconds);
        }
        for prefix in ["x-amz-", "x-goog-"] {
            if query.contains_key(&format!("{prefix}signature")) {
                let Some(started) = query.get(&format!("{prefix}date")).and_then(|v| {
                    DateTime::strptime("%Y%m%dT%H%M%SZ", v)
                        .ok()
                        .and_then(|date| date.to_zoned_datetime(TimeZone::UTC).ok())
                }) else {
                    return now;
                };
                let Some(seconds) = query.get(&format!("{prefix}expires")) else {
                    return now;
                };
                if seconds.is_empty()
                    || seconds.len() > 12
                    || !seconds.bytes().all(|b| b.is_ascii_digit())
                {
                    return now;
                }
                expires = expires.min(
                    started.timestamp().as_second() as f64 + seconds.parse::<f64>().unwrap_or(0.0),
                );
            }
        }
        if query.contains_key("signature")
            && (query.contains_key("googleaccessid") || query.contains_key("awsaccesskeyid"))
        {
            let Some(deadline) = query.get("expires").and_then(|v| v.parse::<i64>().ok()) else {
                return now;
            };
            expires = expires.min(deadline as f64);
        }
    }
    expires
}

impl Cache {
    pub fn new(root: &Path, max_bytes: u64, ttl: f64, respect_headers: bool) -> Result<Self> {
        fs::create_dir_all(root)?;
        let root = root.canonicalize()?;
        let blobs = root.join("bodies");
        fs::create_dir_all(&blobs)?;
        let db = Connection::open(root.join("cache.sqlite3"))?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=OFF;
            CREATE TABLE IF NOT EXISTS responses (key TEXT PRIMARY KEY, filename TEXT, status INTEGER, headers TEXT, size INTEGER, expires REAL, used REAL);
            CREATE TABLE IF NOT EXISTS queue (url TEXT PRIMARY KEY, due REAL, submitted REAL, error TEXT);")?;
        if db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))? < 1 {
            // Legacy rows normalized incomplete bodies to their prefix length.
            // Invalidate only rebuildable responses, preserving queued captures.
            db.execute_batch("BEGIN; DELETE FROM responses; PRAGMA user_version=1; COMMIT;")?;
        }
        // WAL can serve the last committed response while recency updates or
        // eviction write metadata. Sharing the writer's mutex defeats that.
        let reader = Connection::open_with_flags(
            root.join("cache.sqlite3"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        Ok(Self {
            root,
            db: Mutex::new(db),
            reader: Mutex::new(reader),
            blobs,
            max_bytes,
            ttl,
            respect_headers,
            files: Mutex::new(None),
            prune_rows: Mutex::new(None),
            used: Mutex::new(HashMap::new()),
            bytes: AtomicU64::new(0),
            bodies: AtomicU64::new(0),
        })
    }

    #[cfg(test)]
    pub fn get(&self, key: &str, historical: bool, method: &str) -> Result<Option<Replay>> {
        self.get_with_policy(key, historical, method, self.respect_headers)
    }

    pub fn get_with_policy(
        &self,
        key: &str,
        historical: bool,
        method: &str,
        respect_headers: bool,
    ) -> Result<Option<Replay>> {
        // Bodies are immutable: open either retains the complete inode or fails
        // after eviction. Neither case needs the publication/cleanup mutex.
        let row: Option<(String, u16, String, i64, f64)> = self
            .reader
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .prepare_cached(
                "SELECT filename,status,headers,size,expires FROM responses WHERE key=?",
            )?
            .query_row([key], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .optional()?;
        let Some((filename, status, raw, size, expires)) = row else {
            return Ok(None);
        };
        let size = u64::try_from(size).context("Invalid cached body size")?;
        let fields: Vec<(String, String)> = serde_json::from_str(&raw)?;
        // Restrictions also apply to force-cached rows after an operator enables
        // respect-headers. Offline/replay may ignore age, never user isolation.
        if respect_headers && cache_restricted(&fields) {
            return Ok(None);
        }
        let now = epoch();
        if !historical
            && (expires <= now
                || respect_headers && expiry(&fields, now, self.ttl, true, status) <= now)
        {
            return Ok(None);
        }
        let file = if filename.len() == 64 && filename.bytes().all(|b| b.is_ascii_hexdigit()) {
            File::open(self.blobs.join(filename)).ok()
        } else {
            None
        };
        let valid = file
            .as_ref()
            .and_then(|f| f.metadata().ok())
            .is_some_and(|m| m.is_file() && m.len() == size)
            && complete_response(status, &fields, size, method);
        if !valid {
            let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
            db.execute("DELETE FROM responses WHERE key=?", [key])?;
            // A broken body is exceptional. Rebuild from SQLite on the next pass.
            *self.prune_rows.lock().unwrap_or_else(|e| e.into_inner()) = None;
            return Ok(None);
        }
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        used.insert(key.to_owned(), now);
        // Recency is approximate and bounded, independent of total cache size.
        if used.len() > 4096
            && let Some(old) = used.keys().next().cloned()
        {
            used.remove(&old);
        }
        Ok(Some(Replay {
            status,
            headers: fields,
            size,
            file: file.unwrap(),
        }))
    }

    pub fn stage(&self) -> Result<NamedTempFile> {
        let _files = self.files.lock().unwrap_or_else(|e| e.into_inner());
        let file = tempfile::Builder::new()
            .prefix(".tmp-")
            .tempfile_in(&self.root)?;
        // Kernel ownership survives PID reuse and disappears after SIGKILL.
        file.as_file().lock()?;
        Ok(file)
    }

    #[cfg(test)]
    pub fn put(
        &self,
        key: &str,
        status: u16,
        fields: &[(String, String)],
        payload: &mut File,
        method: &str,
    ) -> Result<bool> {
        self.put_with_policy(
            key,
            status,
            fields,
            Payload::Archive(payload),
            method,
            self.respect_headers,
        )
    }

    pub fn put_with_policy(
        &self,
        key: &str,
        status: u16,
        fields: &[(String, String)],
        payload: Payload<'_>,
        method: &str,
        respect_headers: bool,
    ) -> Result<bool> {
        let (payload, verify_copy) = match payload {
            Payload::Capture(file) => (file, false),
            Payload::Archive(file) => (file, true),
        };
        let size = payload.metadata()?.len();
        let Some(expires) = self.accept(status, fields, size, method, respect_headers) else {
            return Ok(false);
        };
        // Proxelar already spooled this response. Different request keys often
        // deliver identical bytes. Check the immutable body under the same lock
        // as eviction before writing a second copy just to unlink it.
        payload.rewind()?;
        let (digest, copied) = copy_hash(payload, None)?;
        payload.rewind()?;
        if copied != size {
            bail!("Capture size changed while publishing");
        }
        if self.publish(key, status, fields, size, method, expires, &digest, None)? {
            return Ok(true);
        }

        let mut staged = self.stage()?;
        // RequestComplete hands us a finished, anonymous Proxelar spool with
        // no remaining writer. Let the kernel copy it without hashing the
        // entire download twice. Archive files can still change on disk, so
        // verify their copied bytes before associating them with the digest.
        let copied = if verify_copy {
            let (actual, copied) = copy_hash(payload, Some(staged.as_file_mut()))?;
            if actual != digest {
                bail!("Capture changed while publishing");
            }
            copied
        } else {
            // Keep the same large writes on platforms without kernel file copying.
            let mut output = std::io::BufWriter::with_capacity(CHUNK, staged.as_file_mut());
            let copied = std::io::copy(payload, &mut output)?;
            output.flush()?;
            copied
        };
        payload.rewind()?;
        if copied != size {
            bail!("Capture size changed while publishing");
        }
        staged.flush()?;
        self.publish(
            key,
            status,
            fields,
            size,
            method,
            expires,
            &digest,
            Some(&staged),
        )
    }

    pub fn put_staged(
        &self,
        key: &str,
        status: u16,
        fields: &[(String, String)],
        payload: &mut NamedTempFile,
        method: &str,
    ) -> Result<bool> {
        let path = payload.path();
        if path.parent() != Some(self.root.as_path())
            || !path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(".tmp-"))
        {
            bail!("Payload is not a cache staging file");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let named = path.metadata()?;
            let opened = payload.as_file().metadata()?;
            if (named.dev(), named.ino()) != (opened.dev(), opened.ino()) {
                bail!("Staging inode changed");
            }
        }
        payload.flush()?;
        let size = payload.as_file().metadata()?.len();
        let Some(expires) = self.accept(status, fields, size, method, self.respect_headers) else {
            return Ok(false);
        };
        payload.as_file_mut().rewind()?;
        let (digest, copied) = copy_hash(payload.as_file_mut(), None)?;
        payload.as_file_mut().rewind()?;
        if copied != size {
            bail!("Capture size changed while publishing");
        }
        self.publish(
            key,
            status,
            fields,
            size,
            method,
            expires,
            &digest,
            Some(payload),
        )
    }

    fn accept(
        &self,
        status: u16,
        fields: &[(String, String)],
        size: u64,
        method: &str,
        respect_headers: bool,
    ) -> Option<f64> {
        if status < 200 || status == 304 || !complete_response(status, fields, size, method) {
            return None;
        }
        let now = epoch();
        let expires = expiry(fields, now, self.ttl, respect_headers, status);
        (!respect_headers || expires > now).then_some(expires)
    }

    #[allow(clippy::too_many_arguments)]
    fn publish(
        &self,
        key: &str,
        status: u16,
        fields: &[(String, String)],
        size: u64,
        method: &str,
        expires: f64,
        digest: &str,
        staged: Option<&NamedTempFile>,
    ) -> Result<bool> {
        let mut files = self.files.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.blobs.join(digest);
        // Publish immutable bytes before the row. Existing open descriptors keep
        // working during eviction; no transaction is held over hashing or copying.
        let published = !path
            .metadata()
            .is_ok_and(|m| m.is_file() && m.len() == size);
        if published {
            let Some(staged) = staged else {
                return Ok(false);
            };
            fs::rename(staged.path(), &path)?;
        }
        let db = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let mut pruning = self.prune_rows.lock().unwrap_or_else(|e| e.into_inner());
        // REPLACE deletes the old row and assigns another id. Invalidate both
        // while holding the writer lock, including writes during a prune.
        if let Some(state) = pruning.as_mut()
            && let Some(id) = db
                .prepare_cached("SELECT rowid FROM responses WHERE key=?")?
                .query_row([key], |row| row.get::<_, i64>(0))
                .optional()?
        {
            state.changed.insert(id);
        }
        db.execute(
            "INSERT OR REPLACE INTO responses VALUES (?,?,?,?,?,?,?)",
            params![
                key,
                digest,
                status,
                serde_json::to_string(&response_headers(fields, size, method, status))?,
                i64::try_from(size).context("Capture exceeds SQLite size range")?,
                expires,
                epoch()
            ],
        )?;
        if let Some(state) = pruning.as_mut() {
            state.changed.insert(db.last_insert_rowid());
            // A long gap between passes must not turn the change set into
            // an unbounded history. A fresh snapshot needs none of it.
            if state.changed.len() > MAX_ROWS {
                *pruning = None;
            }
        }
        drop(pruning);
        drop(db);
        // The scan cannot see rows published after its snapshot. Protect even
        // reused bodies, whose last older reference may be evicted this pass.
        if let Some(recent) = files.as_mut() {
            let (word, bit) = publication_bit(digest);
            recent[word] |= bit;
        }
        // Publication already knows whether this immutable body was new. Keep
        // cheap display totals here; the existing prune scan reconciles them.
        if published {
            self.bytes.fetch_add(size, Ordering::Relaxed);
            self.bodies.fetch_add(1, Ordering::Relaxed);
        }
        // Only a duplicate supplied in a named staging file needs cleanup.
        if !published && let Some(staged) = staged {
            remove_missing_ok(staged.path())?;
        }
        Ok(true)
    }

    pub fn prune(&self) -> Result<()> {
        {
            let mut files = self.files.lock().unwrap_or_else(|e| e.into_inner());
            if files.is_some() {
                return Ok(());
            }
            *files = Some(vec![0; (1 << (4 * DIGEST_PREFIX_LEN)) / 64]);
        }
        let result = self.prune_snapshot();
        if result.is_err() {
            *self.prune_rows.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        // Release the set on errors too, so later maintenance can still run.
        *self.files.lock().unwrap_or_else(|e| e.into_inner()) = None;
        result
    }

    fn prune_snapshot(&self) -> Result<()> {
        // Hits keep recording recency while this snapshot is pruned.
        let used: Vec<_> = self
            .used
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .collect();
        {
            let mut db = self.db.lock().unwrap_or_else(|e| e.into_inner());
            let tx = db.transaction()?;
            {
                let mut update =
                    tx.prepare("UPDATE responses SET used=? WHERE key=? RETURNING rowid")?;
                let mut pruning = self.prune_rows.lock().unwrap_or_else(|e| e.into_inner());
                for (key, time) in used {
                    if let Some(id) = update
                        .query_row(params![time, key], |r| r.get::<_, i64>(0))
                        .optional()?
                        && let Some(state) = pruning.as_mut()
                    {
                        state.changed.insert(id);
                    }
                }
            }
            tx.commit()?;
        }
        if !self.prune_by_body()? {
            *self.prune_rows.lock().unwrap_or_else(|e| e.into_inner()) = None;
            self.prune_on_disk()?;
        }
        for entry in fs::read_dir(&self.root)? {
            let path = entry?.path();
            if !path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(".tmp-"))
            {
                continue;
            }
            let _files = self.files.lock().unwrap_or_else(|e| e.into_inner());
            let file = match File::open(&path) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            match file.try_lock() {
                Ok(()) => remove_missing_ok(&path)?,
                Err(TryLockError::WouldBlock) => (),
                Err(TryLockError::Error(e)) => return Err(e.into()),
            }
        }
        Ok(())
    }

    // All references to a valid body cost the same bytes once. The newest
    // reference decides whether it fits. If it doesn't, the remaining budget
    // can only shrink, so an older alias cannot change that decision.
    fn prune_by_body(&self) -> Result<bool> {
        struct Body {
            size: u64,
            newest: (Option<f64>, std::cmp::Reverse<i64>),
            rows: Vec<i64>,
        }

        // Cap both independently: an empty file can have millions of keys.
        // Larger snapshots use the existing on-disk sort before any mutation.
        const MAX_BODIES: usize = 262_144;
        let mut bodies = HashMap::<[u8; 32], Body>::new();
        let mut evicted = Vec::new();
        let mut db = Connection::open_with_flags(
            self.root.join("cache.sqlite3"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        // Establish the WAL snapshot before handing the writer back. In-process
        // changes after this point belong to the next pass. data_version on the
        // same writer detects commits from other connections, including VACUUM.
        let writer = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let version = writer.query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0))?;
        let snapshot = db.transaction()?;
        snapshot
            .query_row("SELECT rowid FROM responses LIMIT 1", [], |_| Ok(()))
            .optional()?;
        let previous = self
            .prune_rows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(PruneRows {
                version,
                rows: Vec::new(),
                changed: HashSet::new(),
            });
        let current = writer.query_row("PRAGMA data_version", [], |r| r.get::<_, i64>(0))?;
        drop(writer);
        let incremental = previous.filter(|p| p.version == version && version == current);
        let mut entries = Vec::new();
        let mut read = |row: &rusqlite::Row<'_>| -> Result<()> {
            let id = row.get::<_, i64>(0)?;
            let name = row.get_ref(1)?.as_str()?;
            let mut digest = [0; 32];
            if hex::decode_to_slice(name, &mut digest).is_err()
                || name.bytes().any(|b| b.is_ascii_uppercase())
            {
                evicted.push(id);
            } else {
                let size =
                    u64::try_from(row.get::<_, i64>(2)?).context("Invalid cached body size")?;
                entries.push((id, digest, size, row.get::<_, Option<f64>>(3)?));
            }
            Ok(())
        };
        if let Some(mut prior) = incremental {
            prior.rows.retain(|(id, ..)| !prior.changed.contains(id));
            let mut select =
                snapshot.prepare("SELECT rowid,filename,size,used FROM responses WHERE rowid=?")?;
            // Visit dirty pages in B-tree order rather than hash order.
            let mut changed: Vec<_> = prior.changed.into_iter().collect();
            changed.sort_unstable();
            for id in changed {
                if let Some(row) = select.query([id])?.next()? {
                    read(row)?;
                }
            }
            if prior.rows.len() + entries.len() > MAX_ROWS {
                return Ok(false);
            }
            prior.rows.append(&mut entries);
            entries = prior.rows;
        } else {
            let mut select = snapshot.prepare("SELECT rowid,filename,size,used FROM responses")?;
            let mut rows = select.query([])?;
            let mut count = 0;
            while let Some(row) = rows.next()? {
                count += 1;
                if count > MAX_ROWS {
                    return Ok(false);
                }
                read(row)?;
            }
        }
        for &(id, digest, size, used) in &entries {
            let rank = (used, std::cmp::Reverse(id));
            if bodies.len() == MAX_BODIES && !bodies.contains_key(&digest) {
                return Ok(false);
            }
            let body = bodies.entry(digest).or_insert_with(|| Body {
                size: self
                    .blobs
                    .join(hex::encode(digest))
                    .metadata()
                    .ok()
                    .filter(|m| m.is_file())
                    .map_or(u64::MAX, |m| m.len()),
                newest: (None, std::cmp::Reverse(i64::MAX)),
                rows: Vec::new(),
            });
            // Revalidate even unchanged rows: files can disappear or be
            // truncated without changing SQLite or any of the aliases.
            if body.size != size {
                evicted.push(id);
                continue;
            }
            if rank > body.newest {
                body.newest = rank;
            }
            body.rows.push(id);
        }

        let mut ordered: Vec<_> = bodies.values_mut().filter(|b| !b.rows.is_empty()).collect();
        ordered.sort_unstable_by(|a, b| b.newest.partial_cmp(&a.newest).unwrap());
        let mut used = 0;
        for body in ordered {
            if body.size > self.max_bytes - used {
                evicted.append(&mut body.rows);
            } else {
                used += body.size;
            }
        }
        bodies.retain(|_, body| !body.rows.is_empty());

        // Fetch keys only for losers from the same WAL snapshot. Concurrent
        // replacements get a different rowid. Keep disk reads out of the
        // publication lock and limit how many deletes block a cache writer.
        {
            let mut lookup = snapshot.prepare("SELECT key FROM responses WHERE rowid=?")?;
            evicted.sort_unstable();
            for chunk in evicted.chunks(256) {
                let keys = chunk
                    .iter()
                    .map(|&id| lookup.query_row([id], |r| r.get::<_, String>(0)))
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let mut writer = self.db.lock().unwrap_or_else(|e| e.into_inner());
                let tx = writer.transaction()?;
                {
                    let mut delete = tx.prepare("DELETE FROM responses WHERE rowid=? AND key=?")?;
                    for (id, key) in chunk.iter().zip(keys) {
                        delete.execute(params![id, key])?;
                    }
                }
                tx.commit()?;
            }
        }
        snapshot.commit()?;
        entries.retain(|(id, ..)| evicted.binary_search(id).is_err());
        if let Some(state) = self
            .prune_rows
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            state.rows = entries;
        }
        self.bytes.store(used, Ordering::Relaxed);
        self.bodies.store(bodies.len() as u64, Ordering::Relaxed);
        self.remove_orphans(|name| {
            let mut digest = [0; 32];
            Ok(hex::decode_to_slice(name, &mut digest).is_ok() && bodies.contains_key(&digest))
        })?;
        Ok(true)
    }

    fn prune_on_disk(&self) -> Result<()> {
        // The cache and its working set must share the configured storage, not
        // SQLite's system temp directory, which may be a RAM-backed filesystem.
        // The staged-file lifecycle also lets an interrupted prune be reclaimed.
        let staged = self.stage()?;
        // The staging file already has exclusive ownership. In particular,
        // Darwin would conflict with a second SQLite lock on the same inode.
        let mut scratch = Connection::open_with_flags_and_vfs(
            staged.path(),
            rusqlite::OpenFlags::default(),
            "unix-none",
        )?;
        scratch.execute_batch(
            "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
             PRAGMA cache_size=-2048; PRAGMA mmap_size=0;
             CREATE TABLE ordered (
                 used_is_null INTEGER, used, ordinal INTEGER, key TEXT, filename TEXT, size INTEGER,
                 PRIMARY KEY (used_is_null,used DESC,ordinal)
             ) WITHOUT ROWID;
             CREATE TABLE kept (filename TEXT PRIMARY KEY) WITHOUT ROWID;
             CREATE TABLE evicted (key TEXT, ordinal INTEGER);",
        )?;
        {
            // Finish the WAL snapshot before validating any body files. The
            // scratch key replaces the in-memory sort; equal timestamps keep
            // the table scan order and NULL timestamps still sort last.
            let db = Connection::open_with_flags(
                self.root.join("cache.sqlite3"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?;
            let mut select = db.prepare(
                "SELECT used IS NULL,coalesce(used,0),rowid,key,filename,size
                 FROM responses ORDER BY rowid",
            )?;
            let tx = scratch.transaction()?;
            {
                let mut rows = select.query([])?;
                let mut insert = tx.prepare("INSERT INTO ordered VALUES (?,?,?,?,?,?)")?;
                while let Some(row) = rows.next()? {
                    insert.execute(params![
                        row.get::<_, bool>(0)?,
                        ToSqlOutput::Borrowed(row.get_ref(1)?),
                        row.get::<_, i64>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                    ])?;
                }
            }
            tx.commit()?;
        }
        let mut used = 0u64;
        let mut bodies = 0u64;
        {
            let tx = scratch.transaction()?;
            {
                let mut select = tx.prepare(
                    "SELECT key,filename,size,ordinal FROM ordered ORDER BY used_is_null,used DESC,ordinal",
                )?;
                let mut rows = select.query([])?;
                let mut contains = tx.prepare("SELECT 1 FROM kept WHERE filename=?")?;
                let mut keep = tx.prepare("INSERT INTO kept VALUES (?)")?;
                let mut evict = tx.prepare("INSERT INTO evicted VALUES (?,?)")?;
                while let Some(row) = rows.next()? {
                    let key: String = row.get(0)?;
                    let name: String = row.get(1)?;
                    let size =
                        u64::try_from(row.get::<_, i64>(2)?).context("Invalid cached body size")?;
                    let kept = contains.exists([&name])?;
                    let extra = if kept { 0 } else { size };
                    if !self
                        .blobs
                        .join(&name)
                        .metadata()
                        .is_ok_and(|m| m.is_file() && m.len() == size)
                        || used.saturating_add(extra) > self.max_bytes
                    {
                        evict.execute(params![key, row.get::<_, i64>(3)?])?;
                    } else if !kept {
                        keep.execute([name])?;
                        used += extra;
                        bodies += 1;
                    }
                }
            }
            tx.commit()?;
        }
        {
            let mut select = scratch.prepare("SELECT key,ordinal FROM evicted ORDER BY rowid")?;
            let mut rows = select.query([])?;
            let mut db = self.db.lock().unwrap_or_else(|e| e.into_inner());
            let tx = db.transaction()?;
            {
                // INSERT OR REPLACE gives a refreshed key a new rowid.
                let mut delete = tx.prepare("DELETE FROM responses WHERE key=? AND rowid=?")?;
                while let Some(row) = rows.next()? {
                    delete.execute(params![
                        ToSqlOutput::Borrowed(row.get_ref(0)?),
                        row.get::<_, i64>(1)?
                    ])?;
                }
            }
            tx.commit()?;
        }
        self.bytes.store(used, Ordering::Relaxed);
        self.bodies.store(bodies, Ordering::Relaxed);
        let mut contains = scratch.prepare("SELECT 1 FROM kept WHERE filename=?")?;
        self.remove_orphans(|name| Ok(contains.exists([name])?))
    }

    fn remove_orphans(&self, mut kept: impl FnMut(&str) -> Result<bool>) -> Result<()> {
        // Only orphan candidates need the file lock. Check and unlink
        // under the same lock used to publish each body.
        for entry in fs::read_dir(&self.blobs)? {
            let path = entry?.path();
            let name = path.file_name().unwrap().to_string_lossy();
            if !kept(&name)? {
                let (word, bit) = publication_bit(&name);
                let files = self.files.lock().unwrap_or_else(|e| e.into_inner());
                if files.as_ref().unwrap()[word] & bit == 0 {
                    remove_missing_ok(&path)?;
                }
            }
        }
        Ok(())
    }

    pub fn totals(&self) -> (u64, u64) {
        (
            self.bytes.load(Ordering::Relaxed),
            self.bodies.load(Ordering::Relaxed),
        )
    }

    pub fn enqueue(&self, url: &str, delay: f64) -> Result<()> {
        self.db.lock().unwrap_or_else(|e|e.into_inner()).execute(
            "INSERT INTO queue (url,due,submitted,error) VALUES (?,?,NULL,NULL) ON CONFLICT(url) DO UPDATE SET due=excluded.due,submitted=NULL,error=NULL WHERE (queue.submitted < ? OR queue.error IS NOT NULL) AND (queue.error IS NULL OR (queue.error NOT LIKE 'claimed by %' AND queue.error != 'started; inspect hooks.jsonl before resubmitting'))",
            params![url,epoch()+delay,epoch()-DAY])?;
        Ok(())
    }
}

// One bit per 20-bit SHA-256 prefix bounds the scan to 128 KiB of extra
// memory even under sustained writes. A collision only defers an unlink
// until a later scan. Lookup and replay still use the entire digest.
fn publication_bit(name: &str) -> (usize, u64) {
    let prefix = name
        .get(..DIGEST_PREFIX_LEN)
        .and_then(|s| usize::from_str_radix(s, 16).ok())
        .unwrap_or(0);
    (prefix / 64, 1 << (prefix % 64))
}

fn remove_missing_ok(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

fn copy_hash(input: &mut File, mut output: Option<&mut File>) -> Result<(String, u64)> {
    let mut buffer = [0u8; CHUNK];
    let mut digest = Sha256::new();
    let mut size = 0;
    loop {
        let read = input.read(&mut buffer).context("Read capture body")?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
        size += read as u64;
        if let Some(output) = output.as_mut() {
            output.write_all(&buffer[..read])?;
        }
    }
    Ok((hex::encode(digest.finalize()), size))
}

#[cfg(test)]
#[path = "cache_tests.rs"]
mod tests;
