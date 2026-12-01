//! Briefly reuse controller-approved metadata; response bodies always stay on disk.
//! Python remains authoritative for matching, freshness, and navigation side effects.
use proxyapi_models::{HeaderBlock, HeaderField, ProxiedRequest};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    fs::File,
    mem::size_of,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_ENTRIES: usize = 1024;

pub struct Replay {
    pub status: u16,
    pub headers: HeaderBlock,
    pub file: File,
    pub size: u64,
}

struct Grant {
    filename: String,
    status: u16,
    size: u64,
    deadline: Option<f64>,
    headers: HeaderBlock,
    remembered: Instant,
    bytes: usize,
}

struct Entry {
    grant: Arc<Grant>,
    used: u64,
}

#[derive(Default)]
struct Entries {
    values: HashMap<[u8; 32], Entry>,
    bytes: usize,
    clock: u64,
}

pub struct Cache {
    entries: Mutex<Entries>,
    bodies: PathBuf,
    hits: AtomicU64,
}

impl Cache {
    pub fn new(data: &Path) -> Self {
        Self {
            entries: Mutex::new(Entries::default()),
            bodies: data.join("bodies"),
            hits: AtomicU64::new(0),
        }
    }

    pub fn take_hits(&self) -> u64 {
        self.hits.swap(0, Ordering::Relaxed)
    }

    pub fn remember(&self, request: &ProxiedRequest, answer: &serde_json::Value) {
        let Some(grant) = Grant::parse(answer) else {
            return;
        };
        if grant.bytes > MAX_BYTES {
            return;
        }
        let key = exact_key(request);
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        if let Some(previous) = entries.values.remove(&key) {
            entries.bytes -= previous.grant.bytes;
        }
        // Only insertion scans for eviction. Repeated hits have constant-time
        // lookup, and both entry count and metadata bytes remain bounded.
        while entries.values.len() >= MAX_ENTRIES || entries.bytes + grant.bytes > MAX_BYTES {
            let Some(oldest) = entries
                .values
                .iter()
                .min_by_key(|(_, entry)| entry.used)
                .map(|(key, _)| *key)
            else {
                break;
            };
            if let Some(previous) = entries.values.remove(&oldest) {
                entries.bytes -= previous.grant.bytes;
            }
        }
        entries.clock = entries.clock.saturating_add(1);
        let used = entries.clock;
        entries.bytes += grant.bytes;
        entries.values.insert(
            key,
            Entry {
                grant: Arc::new(grant),
                used,
            },
        );
    }

    pub async fn get(&self, request: &ProxiedRequest) -> Option<Replay> {
        let key = exact_key(request);
        let grant = {
            let mut entries = self.entries.lock().ok()?;
            entries.clock = entries.clock.saturating_add(1);
            let used = entries.clock;
            let entry = entries.values.get_mut(&key)?;
            entry.used = used;
            Arc::clone(&entry.grant)
        };
        let checked = Arc::clone(&grant);
        let path = self.bodies.join(&grant.filename);
        // Open/fstat may stall on a busy disk. Keep them off Tokio's network
        // workers; no metadata lock is held across filesystem operations.
        let replay = tokio::task::spawn_blocking(move || -> Option<Replay> {
            if checked.expired() {
                return None;
            }
            // Bodies are immutable by digest. Eviction before open falls back
            // to Python; after open this descriptor survives unlink. The short
            // metadata lifetime intentionally permits record changes and
            // eviction order to take up to one second to become visible.
            let file = File::open(path).ok()?;
            let stat = file.metadata().ok()?;
            if !stat.is_file() || stat.len() != checked.size || checked.expired() {
                return None;
            }
            Some(Replay {
                status: checked.status,
                headers: checked.headers.clone(),
                file,
                size: checked.size,
            })
        })
        .await
        .ok()
        .flatten();
        // A concurrent controller answer may already have replaced this failed
        // grant. Do not discard its newer authorization.
        if replay.is_none()
            && let Ok(mut entries) = self.entries.lock()
            && entries
                .values
                .get(&key)
                .is_some_and(|entry| Arc::ptr_eq(&entry.grant, &grant))
            && let Some(previous) = entries.values.remove(&key)
        {
            entries.bytes -= previous.grant.bytes;
        }
        if replay.is_some() {
            self.hits.fetch_add(1, Ordering::Relaxed);
        }
        replay
    }
}

impl Grant {
    fn parse(answer: &serde_json::Value) -> Option<Self> {
        let value = answer.get("cache")?;
        let filename = value["filename"].as_str()?;
        // The controller supplies a digest, never an arbitrary filesystem path.
        if filename.len() != 64 || !filename.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let mut grant = Self {
            filename: filename.to_owned(),
            status: u16::try_from(answer["status"].as_u64()?).ok()?,
            size: answer["size"].as_u64()?,
            deadline: match value.get("deadline")? {
                serde_json::Value::Null => None,
                deadline => Some(deadline.as_f64()?),
            },
            headers: serde_json::from_value(answer.get("headers")?.clone()).ok()?,
            remembered: Instant::now(),
            bytes: 0,
        };
        if grant.deadline.is_some_and(|deadline| !deadline.is_finite()) || grant.expired() {
            return None;
        }
        // Count owned strings and decoded headers as well as fixed structures;
        // the separate entry cap bounds hash-table/allocator bookkeeping too.
        grant.bytes = size_of::<Grant>()
            + size_of::<Entry>()
            + 32
            + grant.filename.capacity()
            + grant
                .headers
                .iter()
                .map(|field| size_of::<HeaderField>() + field.name().len() + field.value().len())
                .sum::<usize>();
        Some(grant)
    }

    fn expired(&self) -> bool {
        self.remembered.elapsed() >= Duration::from_secs(1)
            || self
                .deadline
                .is_some_and(|deadline| epoch().is_none_or(|now| now >= deadline))
    }
}

fn epoch() -> Option<f64> {
    Some(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_secs_f64(),
    )
}

fn exact_key(request: &ProxiedRequest) -> [u8; 32] {
    let mut hash = Sha256::new();
    let mut field = |bytes: &[u8]| {
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
    };
    field(request.method().as_str().as_bytes());
    field(request.uri().to_string().as_bytes());
    field(format!("{:?}", request.version()).as_bytes());
    field(&(request.headers().len() as u64).to_le_bytes());
    for header in request.headers().iter() {
        field(header.name());
        field(header.value());
    }
    field(request.body());
    // Equal captured prefixes are not equal requests: the larger upload must
    // still pass the controller's truncated-body exclusion. Capture timestamps
    // and request IDs are deliberately absent because they do not select bytes.
    field(&[u8::from(request.body_metadata().truncated)]);
    field(&(request.body_metadata().total_seen as u64).to_le_bytes());
    hash.finalize().into()
}
