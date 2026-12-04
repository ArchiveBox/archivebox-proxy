//! Read-only replay from genuine ArchiveBox response files and WACZ captures.
//! Entity bytes stay in files; ZIP/gzip expansion never creates a body Vec.
use anyhow::{Context, Result, ensure};
use flate2::read::MultiGzDecoder;
use proxyapi_models::ProxiedRequest;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{self, BufRead, BufReader, Read, Seek, Write},
    path::{Component, Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::UNIX_EPOCH,
};
use zip::ZipArchive;

type Fields = Vec<(String, String)>;
pub type Replay = (u16, Fields, File);
type RecordIdentity = (PathBuf, String, u64);

pub struct Archive {
    root: Option<PathBuf>,
    directory: PathBuf,
    db: Mutex<Connection>,
    bytes: AtomicU64,
    files: AtomicU64,
}

impl Archive {
    pub fn new(directory: Option<&Path>, index: &Path) -> Result<Self> {
        let root = directory.map(absolute).transpose()?;
        let db = Connection::open(index)?;
        db.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS sources (path TEXT PRIMARY KEY, stamp TEXT);")?;
        let schema: Option<String> = db
            .query_row(
                "SELECT sql FROM sqlite_master WHERE name='archive'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if schema.is_some_and(|sql| !sql.contains("position")) {
            db.execute_batch("DROP TABLE archive; DELETE FROM sources;")?;
        }
        db.execute_batch("CREATE TABLE IF NOT EXISTS archive (url TEXT, method TEXT, source TEXT, position TEXT, metadata TEXT, timestamp TEXT, PRIMARY KEY(url,method,source,position));")?;
        Ok(Self {
            root,
            directory: absolute(index.parent().unwrap_or(Path::new(".")))?,
            db: Mutex::new(db),
            bytes: AtomicU64::new(0),
            files: AtomicU64::new(0),
        })
    }

    fn contained(&self, path: &Path) -> Result<PathBuf> {
        let path = absolute(path)?;
        ensure!(
            self.root
                .as_ref()
                .is_some_and(|root| path.starts_with(root)),
            "archive path escapes configured collection"
        );
        Ok(path)
    }

    pub fn refresh(&self) -> Result<()> {
        let Some(root) = &self.root else {
            return Ok(());
        };
        let mut files = Vec::new();
        discover(root, &mut files)?;
        let mut current = HashSet::new();
        let (mut bytes, mut count) = (0, 0);
        for candidate in files {
            let mut wacz_size = None;
            let indexed = (|| -> Result<()> {
                let path = self.contained(&candidate)?;
                let source = path.to_string_lossy().into_owned();
                current.insert(source.clone());
                let stat = path.metadata()?;
                if path
                    .extension()
                    .is_some_and(|extension| extension == "wacz")
                {
                    wacz_size = Some(stat.len());
                }
                let stamp = format!(
                    "{}:{}",
                    stat.len(),
                    stat.modified()?.duration_since(UNIX_EPOCH)?.as_nanos()
                );
                let previous: Option<String> = self
                    .db
                    .lock()
                    .unwrap()
                    .query_row("SELECT stamp FROM sources WHERE path=?", [&source], |row| {
                        row.get(0)
                    })
                    .optional()?;
                if previous.as_deref() == Some(&stamp) {
                    return Ok(());
                }
                // Validate the complete source before replacing its last good index.
                // Spooling metadata also avoids materializing a huge CDX in memory.
                let mut staged = tempfile::tempfile_in(&self.directory)?;
                self.entries(&path, &mut staged)?;
                staged.rewind()?;
                let mut db = self.db.lock().unwrap();
                let tx = db.transaction()?;
                tx.execute("DELETE FROM archive WHERE source=?", [&source])?;
                {
                    let mut insert =
                        tx.prepare("INSERT OR REPLACE INTO archive VALUES (?,?,?,?,?,?)")?;
                    for line in BufReader::new(staged).lines() {
                        let row: Vec<String> = serde_json::from_str(&line?)?;
                        insert.execute(params![row[0], row[1], source, row[2], row[3], row[4]])?;
                    }
                }
                tx.execute(
                    "INSERT OR REPLACE INTO sources VALUES (?,?)",
                    params![source, stamp],
                )?;
                tx.commit()?;
                Ok(())
            })();
            if let Err(error) = indexed {
                tracing::warn!(path=%candidate.display(), %error, "Cannot index archive");
            } else if let Some(size) = wacz_size {
                bytes += size;
                count += 1;
            }
        }
        let mut db = self.db.lock().unwrap();
        let removed: Vec<String> = db
            .prepare("SELECT path FROM sources")?
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let tx = db.transaction()?;
        for path in removed.into_iter().filter(|path| !current.contains(path)) {
            tx.execute("DELETE FROM archive WHERE source=?", [&path])?;
            tx.execute("DELETE FROM sources WHERE path=?", [&path])?;
        }
        tx.commit()?;
        // Discovery already stats these files. Publish that snapshot without
        // another directory walk, archive read, or aggregate database query.
        self.bytes.store(bytes, Ordering::Relaxed);
        self.files.store(count, Ordering::Relaxed);
        Ok(())
    }

    pub fn totals(&self) -> (u64, u64) {
        (
            self.bytes.load(Ordering::Relaxed),
            self.files.load(Ordering::Relaxed),
        )
    }

    fn entries(&self, path: &Path, output: &mut File) -> Result<()> {
        if path.extension().is_some_and(|v| v == "jsonl") {
            for (number, line) in BufReader::new(File::open(path)?).lines().enumerate() {
                let line = line?;
                let entry = (|| -> Result<()> {
                    let entry: Value = serde_json::from_str(&line)?;
                    if entry.get("method").and_then(Value::as_str) != Some("GET")
                        || entry.get("status").and_then(Value::as_u64) != Some(200)
                    {
                        return Ok(());
                    }
                    let url = string(&entry, "url")?;
                    self.contained(&path.parent().unwrap().join(string(&entry, "path")?))?;
                    write_entry(
                        output,
                        url,
                        "GET",
                        &number.to_string(),
                        &entry,
                        &timestamp(entry.get("ts").and_then(Value::as_str).unwrap_or("")),
                    )
                })();
                // Loose captures can still be appending a line, and one malformed
                // entry must not discard the other valid responses in that source.
                if let Err(error) = entry {
                    tracing::debug!(%error, "Skipping incomplete loose response");
                }
            }
        } else {
            let mut archive = ZipArchive::new(File::open(path)?)?;
            for index in 0..archive.len() {
                let member = archive.by_index(index)?;
                let name = member.name()?.into_owned();
                if !name.starts_with("indexes/")
                    || ![".cdx", ".cdxj", ".cdx.gz", ".cdxj.gz"]
                        .iter()
                        .any(|suffix| name.ends_with(suffix))
                {
                    continue;
                }
                let reader: Box<dyn Read + '_> = if name.ends_with(".gz") {
                    Box::new(MultiGzDecoder::new(member))
                } else {
                    Box::new(member)
                };
                for line in BufReader::new(reader).lines() {
                    let line = line?;
                    if line.trim().is_empty() || line.starts_with('!') {
                        continue;
                    }
                    let mut parts = line.splitn(3, ' ');
                    parts.next();
                    let when = parts.next().context("missing CDX timestamp")?;
                    let entry: Value =
                        serde_json::from_str(parts.next().context("missing CDX metadata")?)?;
                    let offset = number(&entry, "offset")?;
                    ensure!(number(&entry, "length")? > 0, "invalid WARC record range");
                    let url = string(&entry, "url")?;
                    let method = match entry.get("method") {
                        Some(value) if !value.is_null() && value != "" => value
                            .as_str()
                            .context("invalid CDXJ method")?
                            .to_uppercase(),
                        _ => url
                            .split_once("__wb_method=")
                            .map(|(_, tail)| tail.split('&').next().unwrap().to_uppercase())
                            .unwrap_or_else(|| "GET".into()),
                    };
                    let original = url
                        .split("?__wb_method=")
                        .next()
                        .unwrap()
                        .split("&__wb_method=")
                        .next()
                        .unwrap()
                        .split('#')
                        .next()
                        .unwrap();
                    write_entry(
                        output,
                        original,
                        &method,
                        &format!("{}:{offset}", string(&entry, "filename")?),
                        &entry,
                        &timestamp(when),
                    )?;
                }
            }
        }
        Ok(())
    }

    fn candidates(&self, url: &str, method: &str) -> Result<Vec<(String, String)>> {
        let db = self.db.lock().unwrap();
        Ok(db.prepare("SELECT source,metadata FROM archive WHERE url=? AND method=? ORDER BY timestamp DESC")?.query_map(params![url, method], |row| Ok((row.get(0)?, row.get(1)?)))?.collect::<rusqlite::Result<_>>()?)
    }

    pub fn lookup(&self, request: &ProxiedRequest) -> Result<Option<Replay>> {
        if self.root.is_none() {
            return Ok(None);
        }
        let fields: Fields = request
            .headers()
            .iter()
            .map(|h| (latin1(h.name()), latin1(h.value())))
            .collect();
        if fields.iter().any(|(k, _)| {
            [
                "range",
                "if-none-match",
                "if-modified-since",
                "if-match",
                "if-unmodified-since",
            ]
            .iter()
            .any(|name| k.eq_ignore_ascii_case(name))
        }) {
            return Ok(None);
        }
        let method = request.method().as_str();
        if matches!(method, "GET" | "HEAD") && !request.body().is_empty() {
            return Ok(None);
        }
        let uri = request.uri().to_string();
        let uri = uri.split('#').next().unwrap();
        let accept = values(&fields, "accept-encoding");
        for (source, metadata) in
            self.candidates(uri, if method == "HEAD" { "GET" } else { method })?
        {
            let found = (|| -> Result<Option<Replay>> {
                let entry: Value = serde_json::from_str(&metadata)?;
                let path = self.contained(Path::new(&source))?;
                let result = if path.extension().is_some_and(|value| value == "jsonl") {
                    let mut payload = File::open(
                        self.contained(&path.parent().unwrap().join(string(&entry, "path")?))?,
                    )?;
                    if let Some(expected) = entry
                        .get("responseSha256")
                        .and_then(Value::as_str)
                        .filter(|v| !v.is_empty())
                    {
                        ensure!(
                            hash(&mut payload)? == expected,
                            "saved response digest mismatch"
                        );
                        payload.rewind()?;
                    }
                    let fields = vec![
                        (
                            "Content-Type".into(),
                            entry
                                .get("mimeType")
                                .and_then(Value::as_str)
                                .filter(|v| !v.is_empty())
                                .unwrap_or("application/octet-stream")
                                .into(),
                        ),
                        (
                            "Content-Length".into(),
                            payload.metadata()?.len().to_string(),
                        ),
                    ];
                    Some((200, fields, payload))
                } else {
                    self.warc(&path, &entry, request, uri, &HashSet::new())?
                };
                if let Some((status, mut fields, file)) = result
                    && accepts_encoding(accept.as_deref(), &fields)
                {
                    // Preserve the archive format before the extracted entity is
                    // copied into the response cache; later cache hits override it.
                    fields.retain(|(name, _)| {
                        !name.eq_ignore_ascii_case("x-archivebox-proxy-source")
                    });
                    fields.push((
                        "X-ArchiveBox-Proxy-Source".into(),
                        if path.extension().is_some_and(|value| value == "jsonl") {
                            "responses"
                        } else {
                            "WACZ"
                        }
                        .into(),
                    ));
                    let file = if method == "HEAD" {
                        tempfile::tempfile_in(&self.directory)?
                    } else {
                        file
                    };
                    return Ok(Some((status, fields, file)));
                }
                Ok(None)
            })();
            match found {
                Ok(Some(result)) => return Ok(Some(result)),
                Ok(None) => {}
                Err(error) => tracing::warn!(path=%source, %error, "Cannot replay archive"),
            }
        }
        Ok(None)
    }

    fn warc(
        &self,
        path: &Path,
        entry: &Value,
        request: &ProxiedRequest,
        uri: &str,
        visited: &HashSet<RecordIdentity>,
    ) -> Result<Option<Replay>> {
        let filename = string(entry, "filename")?;
        let offset = number(entry, "offset")?;
        let identity = (path.to_owned(), filename.into(), offset);
        if visited.contains(&identity) || visited.len() >= 8 {
            return Ok(None);
        }
        let mut visited = visited.clone();
        visited.insert(identity);
        ensure!(
            !Path::new(filename).is_absolute()
                && !Path::new(filename)
                    .components()
                    .any(|p| matches!(p, Component::ParentDir)),
            "invalid WARC member path"
        );
        let mut archive = ZipArchive::new(File::open(path)?)?;
        let name = if archive
            .file_names()
            .any(|name| name.is_ok_and(|name| name == filename))
        {
            filename.to_owned()
        } else {
            format!("archive/{filename}")
        };
        let mut member = archive.by_name(&name)?;
        let length = number(entry, "length")?;
        ensure!(
            offset
                .checked_add(length)
                .is_some_and(|end| end <= member.size()),
            "WARC record range exceeds member"
        );
        ensure!(
            io::copy(&mut member.by_ref().take(offset), &mut io::sink())? == offset,
            "truncated WARC member"
        );
        let bounded = member.take(length);
        let mut reader = decoded(bounded)?;
        let Some(warc) = read_headers(&mut reader)? else {
            return Ok(None);
        };
        let kind = field(&warc.1, "WARC-Type").unwrap_or("");
        if !matches!(kind, "response" | "revisit")
            || warc_uri(&warc.1, "WARC-Target-URI") != Some(uri)
            || field(&warc.1, "WARC-Truncated").is_some()
        {
            return Ok(None);
        }
        let warc_length = field(&warc.1, "Content-Length")
            .context("missing WARC length")?
            .parse::<u64>()?;
        let mut block = reader.by_ref().take(warc_length);
        let Some(http) = read_headers(&mut block)? else {
            return Ok(None);
        };
        let status: u16 = http
            .0
            .split_whitespace()
            .nth(1)
            .context("invalid HTTP status")?
            .parse()?;
        if status < 200 || matches!(status, 206 | 304) {
            return Ok(None);
        }
        let mut payload = tempfile::tempfile_in(&self.directory)?;
        copy_payload(&http.1, &mut block, &mut payload)?;
        ensure!(block.limit() == 0, "truncated WARC block");
        payload.rewind()?;
        let method = request.method().as_str();
        if !matches!(method, "GET" | "HEAD") && !paired_request(path, &warc.1, request, uri)? {
            return Ok(None);
        }
        if kind == "revisit" && status != 204 {
            let target = warc_uri(&warc.1, "WARC-Refers-To-Target-URI").unwrap_or(uri);
            let digest = field(&warc.1, "WARC-Payload-Digest");
            let mut resolved = None;
            for (source, raw) in self.candidates(target, method)? {
                let other: Value = serde_json::from_str(&raw)?;
                if digest.is_some_and(|digest| {
                    normalize_digest(other.get("digest").and_then(Value::as_str).unwrap_or(""))
                        != normalize_digest(digest)
                }) {
                    continue;
                }
                if let Some((_, other_fields, file)) = self.warc(
                    &self.contained(Path::new(&source))?,
                    &other,
                    request,
                    target,
                    &visited,
                )? && field(&http.1, "Content-Encoding")
                    .unwrap_or("")
                    .eq_ignore_ascii_case(field(&other_fields, "Content-Encoding").unwrap_or(""))
                {
                    resolved = Some(file);
                    break;
                }
            }
            let Some(file) = resolved else {
                return Ok(None);
            };
            payload = file;
        }
        let size = payload.metadata()?.len();
        if !complete(status, &http.1, size) {
            return Ok(None);
        }
        let mut fields = http.1;
        fields.retain(|(name, _)| {
            !name.eq_ignore_ascii_case("transfer-encoding")
                && !name.eq_ignore_ascii_case("content-length")
        });
        fields.push(("Content-Length".into(), size.to_string()));
        Ok(Some((status, fields, payload)))
    }
}

fn absolute(path: &Path) -> Result<PathBuf> {
    let path = std::path::absolute(path)?;
    match fs::canonicalize(&path) {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // The index can be appended before its body has been renamed into
            // place. Resolve existing ancestors without losing that index row,
            // while still checking containment again when the body is opened.
            let parent = absolute(path.parent().context("missing archive parent")?)?;
            if path.components().next_back() == Some(Component::ParentDir) {
                Ok(parent.parent().unwrap_or(&parent).to_owned())
            } else {
                Ok(parent.join(path.file_name().context("invalid archive path")?))
            }
        }
        Err(error) => Err(error.into()),
    }
}

fn discover(path: &Path, result: &mut Vec<PathBuf>) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            discover(&path, result)?;
        } else if path.file_name().is_some_and(|n| n == "index.jsonl")
            && path
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|n| n == "responses")
            || path.extension().is_some_and(|n| n == "wacz")
                && path
                    .parent()
                    .and_then(Path::file_name)
                    .is_some_and(|n| n == "archivewebpage")
        {
            result.push(path);
        }
    }
    Ok(())
}

fn write_entry(
    out: &mut File,
    url: &str,
    method: &str,
    position: &str,
    entry: &Value,
    when: &str,
) -> Result<()> {
    serde_json::to_writer(
        &mut *out,
        &[url, method, position, &serde_json::to_string(entry)?, when],
    )?;
    out.write_all(b"\n")?;
    Ok(())
}
fn string<'a>(entry: &'a Value, key: &str) -> Result<&'a str> {
    entry
        .get(key)
        .and_then(Value::as_str)
        .with_context(|| format!("invalid CDXJ {key}"))
}
fn number(entry: &Value, key: &str) -> Result<u64> {
    entry
        .get(key)
        .and_then(Value::as_u64)
        .or_else(|| entry.get(key)?.as_str()?.parse().ok())
        .with_context(|| format!("invalid CDXJ {key}"))
}
fn timestamp(value: &str) -> String {
    value.chars().filter(char::is_ascii_digit).collect()
}
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|b| char::from(*b)).collect()
}
fn field<'a>(fields: &'a Fields, name: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}
fn warc_uri<'a>(fields: &'a Fields, name: &str) -> Option<&'a str> {
    // Wget's WARC/1.0 records enclose target URIs in angle brackets;
    // ArchiveWeb.page's WARC/1.1 records use the bare URI.
    field(fields, name).map(|value| {
        value
            .strip_prefix('<')
            .and_then(|v| v.strip_suffix('>'))
            .unwrap_or(value)
    })
}
fn values(fields: &Fields, name: &str) -> Option<String> {
    let items: Vec<_> = fields
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect();
    (!items.is_empty()).then(|| items.join(","))
}
fn normalize_digest(value: &str) -> String {
    value
        .to_lowercase()
        .replace("sha-256:", "sha256:")
        .replace("sha-1:", "sha1:")
}
fn hash(reader: &mut impl Read) -> Result<String> {
    let mut h = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        h.update(&buffer[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

fn decoded<'a>(reader: impl Read + 'a) -> Result<Box<dyn BufRead + 'a>> {
    let mut reader = BufReader::new(reader);
    Ok(if reader.fill_buf()?.starts_with(&[0x1f, 0x8b]) {
        Box::new(BufReader::new(MultiGzDecoder::new(reader)))
    } else {
        Box::new(reader)
    })
}

fn read_headers(reader: &mut impl BufRead) -> Result<Option<(String, Fields)>> {
    // A corrupt capture without a header terminator must not make a body-sized
    // allocation. This bounds both individual lines and the whole header block.
    let mut reader = reader.take(1024 * 1024);
    let mut line = Vec::new();
    let first = loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            return Ok(None);
        }
        let value = latin1(&line).trim_end_matches(['\r', '\n']).to_owned();
        if !value.is_empty() {
            break value;
        }
    };
    let mut fields: Fields = Vec::new();
    loop {
        line.clear();
        ensure!(
            reader.read_until(b'\n', &mut line)? != 0,
            "truncated record headers"
        );
        let value = latin1(&line).trim_end_matches(['\r', '\n']).to_owned();
        if value.is_empty() {
            break;
        }
        if value.starts_with([' ', '\t']) {
            let (_, previous) = fields
                .last_mut()
                .context("header continuation without field")?;
            previous.push(' ');
            previous.push_str(value.trim());
        } else {
            let (name, value) = value.split_once(':').context("invalid record header")?;
            fields.push((name.to_owned(), value.trim().to_owned()));
        }
    }
    Ok(Some((first, fields)))
}

fn copy_payload(fields: &Fields, reader: &mut impl BufRead, out: &mut impl Write) -> Result<u64> {
    if !field(fields, "Transfer-Encoding")
        .is_some_and(|value| value.eq_ignore_ascii_case("chunked"))
    {
        return Ok(io::copy(reader, out)?);
    }
    let mut total = 0;
    loop {
        let mut line = String::new();
        ensure!(
            reader.by_ref().take(1024 * 1024).read_line(&mut line)? > 0 && line.ends_with('\n'),
            "truncated or oversized chunk size"
        );
        let length = u64::from_str_radix(line.split(';').next().unwrap().trim(), 16)?;
        if length == 0 {
            loop {
                line.clear();
                ensure!(
                    reader.by_ref().take(1024 * 1024).read_line(&mut line)? > 0
                        && line.ends_with('\n'),
                    "truncated or oversized chunk trailer"
                );
                if line.trim_end_matches(['\r', '\n']).is_empty() {
                    break;
                }
            }
            return Ok(total);
        }
        let copied = io::copy(&mut reader.by_ref().take(length), out)?;
        ensure!(copied == length, "truncated chunk data");
        total += copied;
        let mut ending = [0; 2];
        reader.read_exact(&mut ending)?;
        ensure!(ending == *b"\r\n", "invalid chunk ending");
    }
}

fn complete(status: u16, fields: &Fields, size: u64) -> bool {
    if matches!(status, 204 | 205 | 304) {
        return size == 0;
    }
    fields
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .all(|(_, value)| {
            value.split(',').all(|v| {
                !v.trim().is_empty()
                    && v.trim().bytes().all(|b| b.is_ascii_digit())
                    && v.trim().parse::<u64>() == Ok(size)
            })
        })
}

fn paired_request(
    path: &Path,
    response: &Fields,
    request: &ProxiedRequest,
    uri: &str,
) -> Result<bool> {
    let response_id = field(response, "WARC-Record-ID");
    let associations: HashSet<_> = response
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("WARC-Concurrent-To"))
        .map(|(_, value)| value.as_str())
        .collect();
    let wanted_hash = Sha256::digest(request.body());
    let mut archive = ZipArchive::new(File::open(path)?)?;
    for index in 0..archive.len() {
        let member = archive.by_index(index)?;
        if !member.name()?.ends_with(".warc") && !member.name()?.ends_with(".warc.gz") {
            continue;
        }
        let mut reader = decoded(member)?;
        while let Some((_, fields)) = read_headers(&mut reader)? {
            let length = field(&fields, "Content-Length")
                .context("missing WARC length")?
                .parse::<u64>()?;
            let mut block = reader.by_ref().take(length);
            let associated = field(&fields, "WARC-Record-ID")
                .is_some_and(|id| associations.contains(id))
                || fields.iter().any(|(key, value)| {
                    key.eq_ignore_ascii_case("WARC-Concurrent-To")
                        && Some(value.as_str()) == response_id
                });
            if field(&fields, "WARC-Type") == Some("request")
                && field(&fields, "WARC-Truncated").is_none()
                && warc_uri(&fields, "WARC-Target-URI") == Some(uri)
                && associated
                && let Some((line, headers)) = read_headers(&mut block)?
                && line.split_whitespace().next() == Some(request.method().as_str())
            {
                let mut digest = HashWriter(Sha256::new());
                let size = copy_payload(&headers, &mut block, &mut digest)?;
                ensure!(block.limit() == 0, "truncated paired request");
                if size == request.body().len() as u64 && digest.0.finalize() == wanted_hash {
                    return Ok(true);
                }
            }
            io::copy(&mut block, &mut io::sink())?;
            ensure!(block.limit() == 0, "truncated WARC block");
        }
    }
    Ok(false)
}
struct HashWriter(Sha256);
impl Write for HashWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.update(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn accepts_encoding(accept: Option<&str>, fields: &Fields) -> bool {
    let Some(accept) = accept else {
        return true;
    };
    let mut qualities = HashMap::new();
    for item in accept.to_lowercase().split(',') {
        let mut parts = item.trim().split(';');
        let coding = parts.next().unwrap().trim();
        if coding.is_empty() {
            continue;
        }
        let mut quality: f64 = 1.0;
        for parameter in parts {
            if let Some((key, value)) = parameter.trim().split_once('=')
                && key == "q"
            {
                quality = value.trim().parse().unwrap_or(0.0);
            }
        }
        qualities.insert(
            coding.to_owned(),
            if (0.0..=1.0).contains(&quality) {
                quality
            } else {
                0.0
            },
        );
    }
    let encoded = values(fields, "content-encoding")
        .unwrap_or_else(|| "identity".into())
        .to_lowercase();
    encoded.split(',').all(|coding| {
        let coding = coding.trim();
        *qualities
            .get(coding)
            .or_else(|| qualities.get("*"))
            .unwrap_or(&if coding == "identity" { 1.0 } else { 0.0 })
            > 0.0
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use proxyapi_models::{HeaderBlock, HeaderField};
    const URL: &str = "https://news.ycombinator.com/y18.svg";
    const DIGEST: &str = "e1b6622b6ea15f1f48dfda6e720265cd426981d2a7ae1f9d7ddeb8409897c6ff";

    fn request(url: &str, method: &str, body: &[u8], fields: &[(&str, &str)]) -> ProxiedRequest {
        let headers = fields
            .iter()
            .map(|(key, value)| HeaderField::new(key.as_bytes(), value.as_bytes()).unwrap())
            .collect::<HeaderBlock>();
        ProxiedRequest::new(
            method.parse().unwrap(),
            url.parse().unwrap(),
            http::Version::HTTP_11,
            headers,
            Bytes::copy_from_slice(body),
            0,
        )
    }
    fn get() -> ProxiedRequest {
        request(URL, "GET", b"", &[])
    }
    fn copy_tree(source: &Path, target: &Path) -> Result<()> {
        fs::create_dir_all(target)?;
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                copy_tree(&entry.path(), &target.join(entry.file_name()))?;
            } else {
                fs::copy(entry.path(), target.join(entry.file_name()))?;
            }
        }
        Ok(())
    }
    fn fixture(name: &str) -> Result<(tempfile::TempDir, Archive, PathBuf)> {
        let _ = tracing_subscriber::fmt().with_test_writer().try_init();
        let temporary = tempfile::tempdir()?;
        let root = temporary.path().join("collection");
        copy_tree(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../tests/fixtures")
                .join(name),
            &root.join(name),
        )?;
        let archive = Archive::new(Some(&root), &temporary.path().join("fallback.sqlite3"))?;
        archive.refresh()?;
        Ok((temporary, archive, root))
    }
    fn count(archive: &Archive) -> i64 {
        archive
            .db
            .lock()
            .unwrap()
            .query_row("SELECT count(*) FROM archive", [], |row| row.get(0))
            .unwrap()
    }
    fn loose(root: &Path) -> Result<(PathBuf, Value)> {
        let index = root.join("responses/index.jsonl");
        let line = BufReader::new(File::open(&index)?)
            .lines()
            .next()
            .unwrap()?;
        let entry: Value = serde_json::from_str(&line)?;
        Ok((root.join("responses").join(string(&entry, "path")?), entry))
    }
    #[test]
    fn original_wacz_response_is_unchanged() -> Result<()> {
        let (_temporary, archive, root) = fixture("archivewebpage")?;
        let path = root.join("archivewebpage/archivewebpage.wacz");
        let before = hash(&mut File::open(&path)?)?;
        assert_eq!(archive.totals(), (path.metadata()?.len(), 1));
        let (status, fields, mut payload) =
            archive.lookup(&get())?.context("missing WACZ response")?;
        assert_eq!(status, 200);
        assert_eq!(hash(&mut payload)?, DIGEST);
        payload.rewind()?;
        let mut prefix = [0; 4096];
        let length = payload.read(&mut prefix)?;
        assert!(prefix[..length].windows(4).any(|w| w == b"<svg"));
        assert!(
            field(&fields, "Content-Type")
                .unwrap()
                .starts_with("image/svg+xml")
        );
        assert_eq!(hash(&mut File::open(path)?)?, before);
        assert_eq!(count(&archive), 6);
        archive.refresh()?;
        assert_eq!(count(&archive), 6);
        Ok(())
    }
    #[test]
    fn loose_digest_and_head() -> Result<()> {
        let (_temporary, archive, root) = fixture("responses")?;
        let (status, fields, mut payload) = archive.lookup(&get())?.unwrap();
        assert_eq!(status, 200);
        assert_eq!(hash(&mut payload)?, DIGEST);
        let (head_status, head_fields, mut body) =
            archive.lookup(&request(URL, "HEAD", b"", &[]))?.unwrap();
        assert_eq!((head_status, head_fields), (status, fields));
        assert_eq!(body.read(&mut [0])?, 0);
        fs::write(loose(&root)?.0, b"corrupt")?;
        assert!(archive.lookup(&get())?.is_none());
        Ok(())
    }
    #[test]
    fn indexed_body_can_arrive_after_index_refresh() -> Result<()> {
        let (temporary, _archive, root) = fixture("responses")?;
        let payload = loose(&root)?.0;
        let pending = temporary.path().join("pending.svg");
        fs::rename(&payload, &pending)?;
        let db = temporary.path().join("new-index.sqlite3");
        let archive = Archive::new(Some(&root), &db)?;
        archive.refresh()?;
        assert!(archive.lookup(&get())?.is_none());
        assert_eq!(count(&archive), 1);
        fs::rename(pending, payload)?;
        assert_eq!(hash(&mut archive.lookup(&get())?.unwrap().2)?, DIGEST);
        Ok(())
    }
    #[test]
    fn corrupt_or_missing_archive_is_miss() -> Result<()> {
        let (_temporary, archive, root) = fixture("archivewebpage")?;
        let path = root.join("archivewebpage/archivewebpage.wacz");
        fs::OpenOptions::new()
            .write(true)
            .open(&path)?
            .set_len(100)?;
        archive.refresh()?;
        assert!(archive.lookup(&get())?.is_none());
        fs::remove_file(path)?;
        archive.refresh()?;
        assert_eq!(count(&archive), 0);
        Ok(())
    }
    #[test]
    fn wrong_url_method_body_and_range_miss() -> Result<()> {
        let (_temporary, archive, _root) = fixture("archivewebpage")?;
        for req in [
            request(&format!("{URL}?different=1"), "GET", b"", &[]),
            request(URL, "POST", b"changed", &[]),
            request(URL, "GET", b"changed", &[]),
            request(URL, "GET", b"", &[("Range", "bytes=0-10")]),
        ] {
            assert!(archive.lookup(&req)?.is_none());
        }
        Ok(())
    }
    #[cfg(unix)]
    #[test]
    fn symlink_cannot_escape_collection() -> Result<()> {
        let (temporary, archive, root) = fixture("responses")?;
        let payload = loose(&root)?.0;
        let outside = temporary.path().join("outside.svg");
        fs::rename(&payload, &outside)?;
        std::os::unix::fs::symlink(outside, payload)?;
        assert!(archive.lookup(&get())?.is_none());
        Ok(())
    }
    #[test]
    fn disabled_archive_is_miss() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let archive = Archive::new(None, &temporary.path().join("index.sqlite3"))?;
        archive.refresh()?;
        assert!(archive.lookup(&get())?.is_none());
        Ok(())
    }
    #[test]
    fn malformed_loose_url_does_not_abort_other_records() -> Result<()> {
        let (_temporary, archive, root) = fixture("responses")?;
        let (_, entry) = loose(&root)?;
        let mut file = fs::OpenOptions::new()
            .append(true)
            .open(root.join("responses/index.jsonl"))?;
        for url in [
            serde_json::json!({"invalid": URL}),
            serde_json::json!([URL]),
            serde_json::json!(URL),
        ] {
            let mut entry = entry.clone();
            entry["url"] = url;
            serde_json::to_writer(&mut file, &entry)?;
            file.write_all(b"\n")?;
        }
        archive.refresh()?;
        assert_eq!(hash(&mut archive.lookup(&get())?.unwrap().2)?, DIGEST);
        Ok(())
    }
    #[test]
    fn real_post_pairs_in_both_record_orders_and_member_layouts() -> Result<()> {
        for capture in ["wget", "archivewebpage-post"] {
            for root_members in [false, true] {
                let (_temporary, archive, root) = fixture(capture)?;
                if root_members {
                    let mut paths = Vec::new();
                    discover(&root, &mut paths)?;
                    let path = paths
                        .iter()
                        .find(|p| p.extension().is_some_and(|x| x == "wacz"))
                        .unwrap();
                    let mut source = ZipArchive::new(File::open(path)?)?;
                    let mut replacement = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
                    {
                        let mut target = zip::ZipWriter::new(replacement.as_file_mut());
                        for index in 0..source.len() {
                            let mut member = source.by_index(index)?;
                            let original = member.name()?;
                            let name = original
                                .strip_prefix("archive/")
                                .unwrap_or(&original)
                                .to_owned();
                            target.start_file(name, zip::write::SimpleFileOptions::default())?;
                            io::copy(&mut member, &mut target)?;
                        }
                        target.finish()?;
                    }
                    replacement.persist(path)?;
                    archive.refresh()?;
                }
                let req = request(
                    "https://httpbingo.org/status/200",
                    "POST",
                    b"archivebox-proxy=recorded-public-post",
                    &[],
                );
                let (status, _, mut payload) = archive.lookup(&req)?.with_context(|| {
                    format!("POST missing {capture} root_members={root_members}")
                })?;
                assert_eq!(status, 200);
                assert_eq!(payload.read(&mut [0])?, 0);
                assert!(
                    archive
                        .lookup(&request(
                            "https://httpbingo.org/status/200",
                            "POST",
                            b"archivebox-proxy=recorded-public-post ",
                            &[]
                        ))?
                        .is_none()
                );
            }
        }
        Ok(())
    }
    #[test]
    fn compression_must_be_accepted() -> Result<()> {
        let (_temporary, archive, _root) = fixture("wget")?;
        let req = request(
            "https://news.ycombinator.com/",
            "GET",
            b"",
            &[("Accept-Encoding", "gzip")],
        );
        let (status, _, payload) = archive.lookup(&req)?.context("missing gzip response")?;
        assert_eq!(status, 200);
        let mut decoded = MultiGzDecoder::new(payload);
        let mut bytes = [0; 65546];
        let mut tail = 0;
        let mut found = false;
        loop {
            let n = decoded.read(&mut bytes[tail..])?;
            if n == 0 {
                break;
            }
            found |= bytes[..tail + n].windows(11).any(|w| w == b"Hacker News");
            let end = tail + n;
            tail = end.min(10);
            bytes.copy_within(end - tail..end, 0);
        }
        assert!(found);
        for value in ["identity", "gzip;q=0", "br", ""] {
            assert!(
                archive
                    .lookup(&request(
                        "https://news.ycombinator.com/",
                        "GET",
                        b"",
                        &[("Accept-Encoding", value)]
                    ))?
                    .is_none()
            );
        }
        Ok(())
    }
    #[test]
    fn replay_file_survives_capture_removal() -> Result<()> {
        for capture in ["responses", "archivewebpage"] {
            let (_temporary, archive, root) = fixture(capture)?;
            let (status, fields, mut payload) = archive.lookup(&get())?.unwrap();
            assert_eq!(status, 200);
            assert!(
                field(&fields, "Content-Length")
                    .unwrap()
                    .bytes()
                    .all(|b| b.is_ascii_digit())
            );
            assert_eq!(payload.stream_position()?, 0);
            fs::remove_dir_all(root)?;
            assert_eq!(hash(&mut payload)?, DIGEST);
            payload.rewind()?;
            let mut prefix = [0; 4096];
            let n = payload.read(&mut prefix)?;
            assert!(prefix[..n].windows(4).any(|w| w == b"<svg"));
            drop(payload);
            assert!(archive.lookup(&get())?.is_none());
        }
        Ok(())
    }
    #[cfg(unix)]
    #[test]
    fn encoding_misses_close_extracted_files() -> Result<()> {
        // macOS /dev/fd entries are not symlinks. Isolate the real descriptor
        // count in one test process so parallel tests cannot mask a leak.
        if std::env::var_os("ARCHIVE_FD_TEST_CHILD").is_none() {
            let status = std::process::Command::new(std::env::current_exe()?)
                .args([
                    "--exact",
                    "archive::tests::encoding_misses_close_extracted_files",
                    "--test-threads=1",
                ])
                .env("ARCHIVE_FD_TEST_CHILD", "1")
                .status()?;
            assert!(status.success());
            return Ok(());
        }
        let (_temporary, archive, _root) = fixture("wget")?;
        let descriptors = || -> usize { fs::read_dir("/dev/fd").unwrap().count() };
        let req = request(
            "https://news.ycombinator.com/",
            "GET",
            b"",
            &[("Accept-Encoding", "identity")],
        );
        let before = descriptors();
        for _ in 0..20 {
            assert!(archive.lookup(&req)?.is_none());
        }
        assert_eq!(descriptors(), before);
        Ok(())
    }
}
