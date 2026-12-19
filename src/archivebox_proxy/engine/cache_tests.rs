use super::*;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::Arc;

const URL: &str = "https://news.ycombinator.com/y18.svg";
fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../tests/fixtures")
}
fn svg() -> PathBuf {
    fs::read_dir(fixtures().join("responses/all"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
}
fn cache(dir: &Path, max: u64) -> Cache {
    Cache::new(dir, max, DAY, false).unwrap()
}
fn put(cache: &Cache, key: &str, path: &Path) -> bool {
    cache
        .put(key, 200, &[], &mut File::open(path).unwrap(), "GET")
        .unwrap()
}
fn same_file(mut actual: File, path: &Path) {
    let mut expected = File::open(path).unwrap();
    let mut a = [0; 8192];
    let mut b = [0; 8192];
    loop {
        let n = actual.read(&mut a).unwrap();
        let m = expected.read(&mut b).unwrap();
        assert_eq!(n, m);
        assert_eq!(&a[..n], &b[..m]);
        if n == 0 {
            break;
        }
    }
}
fn db_count(cache: &Cache) -> i64 {
    cache
        .db
        .lock()
        .unwrap()
        .query_row("SELECT count(*) FROM responses", [], |r| r.get(0))
        .unwrap()
}
fn staged_paths(cache: &Cache) -> Vec<PathBuf> {
    fs::read_dir(&cache.root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(".tmp-")
        })
        .collect()
}

#[test]
fn python_fingerprint_matches_existing_real_wacz_requests() {
    // These expected digests were produced by Python's original fingerprint
    // from the checked-in WACZ requests, including the real POST fixture.
    let records: serde_json::Value =
        serde_json::from_reader(File::open(fixtures().join("cache-keys.json")).unwrap()).unwrap();
    for record in records.as_array().unwrap() {
        let request: ProxiedRequest = serde_json::from_value(record["request"].clone()).unwrap();
        for (field, selected) in [
            ("all", "*"),
            ("selected", "range,accept-encoding,content-type"),
            ("none", ""),
        ] {
            assert_eq!(
                fingerprint(&request, selected, true),
                record[field].as_str().unwrap(),
                "{} {field}",
                record["capture"]
            );
        }
    }
    let mut encoded = String::new();
    python_string("\u{7f}\u{80}\u{ff}\u{100}🙂\n\"\\", &mut encoded);
    assert_eq!(
        encoded,
        "\"\\u007f\\u0080\\u00ff\\u0100\\ud83d\\ude42\\n\\\"\\\\\""
    );
}

#[test]
fn legacy_rows_are_invalidated_without_losing_queue() {
    let tmp = tempfile::tempdir().unwrap();
    let bodies = tmp.path().join("bodies");
    fs::create_dir(&bodies).unwrap();
    let mut prefix = [0; 100];
    File::open(svg()).unwrap().read_exact(&mut prefix).unwrap();
    let name = hex::encode(Sha256::digest(prefix));
    fs::write(bodies.join(&name), prefix).unwrap();
    let db = Connection::open(tmp.path().join("cache.sqlite3")).unwrap();
    db.execute_batch("CREATE TABLE responses (key TEXT PRIMARY KEY, filename TEXT, status INTEGER, headers TEXT, size INTEGER, expires REAL, used REAL); CREATE TABLE queue (url TEXT PRIMARY KEY, due REAL, submitted REAL, error TEXT);").unwrap();
    db.execute(
        "INSERT INTO responses VALUES (?,?,?,?,?,?,?)",
        params![
            "old",
            name,
            200,
            r#"[["Content-Length","100"]]"#,
            100,
            epoch() + DAY,
            epoch()
        ],
    )
    .unwrap();
    db.execute("INSERT INTO queue VALUES (?,123,NULL,NULL)", [URL])
        .unwrap();
    drop(db);
    let c = cache(tmp.path(), 50 << 30);
    assert!(c.get("old", true, "GET").unwrap().is_none());
    let queued: (String, f64, Option<f64>, Option<String>) =
        c.db.lock()
            .unwrap()
            .query_row("SELECT * FROM queue", [], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .unwrap();
    assert_eq!(queued, (URL.into(), 123.0, None, None));
    assert!(put(&c, "complete", &svg()));
    drop(c);
    let c = cache(tmp.path(), 50 << 30);
    same_file(
        c.get("complete", false, "GET").unwrap().unwrap().file,
        &svg(),
    );
    c.prune().unwrap();
    assert!(!bodies.join(name).exists());
}

#[test]
fn opened_replay_survives_eviction() {
    let tmp = tempfile::tempdir().unwrap();
    let c = cache(tmp.path(), 1);
    assert!(put(&c, "svg", &svg()));
    let hit = c.get("svg", false, "GET").unwrap().unwrap();
    c.prune().unwrap();
    assert!(c.get("svg", false, "GET").unwrap().is_none());
    assert_eq!(fs::read_dir(&c.blobs).unwrap().count(), 0);
    same_file(hit.file, &svg());
}

#[test]
fn prune_keeps_recent_valid_unique_bytes_within_capacity() {
    let tmp = tempfile::tempdir().unwrap();
    let c = cache(tmp.path(), 12);
    let fixture = fs::read(svg()).unwrap();
    let save_blob = |start: usize, size: usize| {
        let bytes = &fixture[start..start + size];
        let name = hex::encode(Sha256::digest(bytes));
        fs::write(c.blobs.join(&name), bytes).unwrap();
        name
    };
    let oversized = save_blob(0, 13);
    let expired = save_blob(14, 5);
    let first_tie = save_blob(19, 4);
    let second_tie = save_blob(23, 4);
    let small = save_blob(27, 3);
    let orphan = save_blob(30, 2);
    let too_late = save_blob(32, 1);
    let open_replay = File::open(c.blobs.join(&second_tie)).unwrap();
    {
        let db = c.db.lock().unwrap();
        let now = epoch();
        for (key, name, size, used, expires) in [
            ("oversized", &oversized, 13, Some(6.0), now + DAY),
            ("expired", &expired, 5, Some(5.0), now - DAY),
            ("z-first-tie", &first_tie, 4, Some(4.0), now + DAY),
            ("a-second-tie", &second_tie, 4, Some(4.0), now + DAY),
            ("wrong-size", &expired, 6, Some(3.0), now + DAY),
            ("missing", &"a".repeat(64), 1, Some(2.0), now + DAY),
            ("small", &small, 3, Some(1.0), now + DAY),
            ("duplicate", &expired, 5, None, now + DAY),
            ("too-late", &too_late, 1, None, now + DAY),
        ] {
            db.execute(
                "INSERT INTO responses VALUES (?,?,200,'[]',?,?,?)",
                params![key, name, size, expires, used],
            )
            .unwrap();
        }
    }
    c.prune().unwrap();
    assert_eq!(c.totals(), (12, 3));
    let db = c.db.lock().unwrap();
    let mut query = db
        .prepare("SELECT key FROM responses ORDER BY key")
        .unwrap();
    let keys = query
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(keys, ["duplicate", "expired", "small", "z-first-tie"]);
    drop(query);
    drop(db);
    assert!(c.blobs.join(&first_tie).is_file());
    assert!(c.blobs.join(&expired).is_file());
    assert!(c.blobs.join(&small).is_file());
    for name in [oversized, second_tie, orphan, too_late] {
        assert!(!c.blobs.join(name).exists());
    }
    let mut already_open = Vec::new();
    (&open_replay).read_to_end(&mut already_open).unwrap();
    assert_eq!(already_open, fixture[23..27]);
    assert!(c.get("expired", false, "GET").unwrap().is_none());
    assert!(c.get("expired", true, "GET").unwrap().is_some());
    assert!(staged_paths(&c).is_empty());
}

#[test]
fn replay_reads_committed_rows_while_metadata_writer_is_busy() {
    let tmp = tempfile::tempdir().unwrap();
    let c = cache(tmp.path(), 50 << 30);
    assert!(put(&c, "svg", &svg()));
    std::thread::scope(|scope| {
        let mut writer = c.db.lock().unwrap();
        let tx = writer.transaction().unwrap();
        tx.execute("UPDATE responses SET expires=0 WHERE key='svg'", [])
            .unwrap();
        let (send, received) = std::sync::mpsc::channel();
        let cache = &c;
        scope.spawn(move || {
            let _ = send.send(cache.get("svg", false, "GET"));
        });
        // This is a real uncommitted SQLite write. WAL readers must still serve
        // the previous complete response without waiting for maintenance.
        let replay = received.recv_timeout(Duration::from_secs(1));
        tx.commit().unwrap();
        drop(writer);
        same_file(
            replay
                .expect("cache hit waited for the metadata writer")
                .unwrap()
                .unwrap()
                .file,
            &svg(),
        );
    });
    assert!(c.get("svg", false, "GET").unwrap().is_none());
}

#[test]
fn staged_capture_preserves_inode_and_live_writer_lock() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let c = cache(tmp.path(), 50 << 30);
    let mut staged = c.stage().unwrap();
    std::io::copy(&mut File::open(svg()).unwrap(), &mut staged).unwrap();
    staged.flush().unwrap();
    let before = staged.as_file().metadata().unwrap();
    let path = staged.path().to_owned();
    c.prune().unwrap();
    assert!(path.exists());
    assert!(c.put_staged("svg", 200, &[], &mut staged, "GET").unwrap());
    let hit = c.get("svg", false, "GET").unwrap().unwrap();
    let after = hit.file.metadata().unwrap();
    assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
    same_file(hit.file, &svg());
    assert!(!path.exists());
    assert!(staged_paths(&c).is_empty());
}

#[test]
fn failed_publication_cleans_staging_and_never_exposes_row() {
    let tmp = tempfile::tempdir().unwrap();
    let c = cache(tmp.path(), 50 << 30);
    c.db.lock()
        .unwrap()
        .execute_batch("PRAGMA query_only=ON")
        .unwrap();
    {
        let mut staged = c.stage().unwrap();
        std::io::copy(&mut File::open(svg()).unwrap(), &mut staged).unwrap();
        assert!(
            c.put_staged("failed", 200, &[], &mut staged, "GET")
                .is_err()
        );
    }
    assert!(staged_paths(&c).is_empty());
    assert!(c.get("failed", false, "GET").unwrap().is_none());
    c.db.lock()
        .unwrap()
        .execute_batch("PRAGMA query_only=OFF")
        .unwrap();
    c.prune().unwrap();
    assert_eq!(fs::read_dir(&c.blobs).unwrap().count(), 0);
}

#[test]
fn requeue_clears_failure_and_preserves_inflight_work() {
    let tmp = tempfile::tempdir().unwrap();
    let c = cache(tmp.path(), 50 << 30);
    c.enqueue(URL, 10.0).unwrap();
    c.db.lock()
        .unwrap()
        .execute(
            "UPDATE queue SET submitted=?,error='hook exited 1'",
            [epoch()],
        )
        .unwrap();
    c.enqueue(URL, 20.0).unwrap();
    let row = || {
        c.db.lock()
            .unwrap()
            .query_row("SELECT due,submitted,error FROM queue", [], |r| {
                Ok((
                    r.get::<_, f64>(0)?,
                    r.get::<_, Option<f64>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })
            .unwrap()
    };
    let queued = row();
    assert_eq!(queued.1, None);
    assert_eq!(queued.2, None);
    c.enqueue(URL, 500.0).unwrap();
    assert_eq!(row(), queued);
    for state in [
        "claimed by 123",
        "started; inspect hooks.jsonl before resubmitting",
    ] {
        c.db.lock()
            .unwrap()
            .execute("UPDATE queue SET submitted=1,error=?", [state])
            .unwrap();
        c.enqueue(URL, 10.0).unwrap();
        let result = row();
        assert_eq!(result.1, Some(1.0));
        assert_eq!(result.2.as_deref(), Some(state));
    }
}

#[test]
fn prune_preserves_responses_published_during_the_scan() {
    let tmp = tempfile::tempdir().unwrap();
    let c = cache(tmp.path(), 50 << 30);
    let body = fs::read(svg()).unwrap();
    // Each prefix has a distinct digest, so an earlier row cannot keep a
    // newly published body alive. All responses fit comfortably on disk.
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            for end in 1..=body.len() {
                let mut staged = c.stage().unwrap();
                staged.write_all(&body[..end]).unwrap();
                assert!(
                    c.put_staged(&end.to_string(), 200, &[], &mut staged, "GET")
                        .unwrap()
                );
            }
        });
        while !writer.is_finished() {
            c.prune().unwrap();
        }
        writer.join().unwrap();
    });
    let mut replayed = vec![0; body.len()];
    for end in 1..=body.len() {
        let mut hit = c.get(&end.to_string(), true, "GET").unwrap().unwrap();
        assert_eq!(hit.size, end as u64);
        hit.file.read_exact(&mut replayed[..end]).unwrap();
        assert_eq!(replayed[..end], body[..end]);
    }
}

#[test]
fn concurrent_publication_and_prune_keep_complete_blobs() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = [svg(), fixtures().join("archivewebpage/archivewebpage.wacz")];
    let c = Arc::new(cache(tmp.path(), paths[0].metadata().unwrap().len()));
    std::thread::scope(|scope| {
        let mut work = Vec::new();
        for i in 0..40 {
            let c = Arc::clone(&c);
            let path = paths[i % 2].clone();
            work.push(scope.spawn(move || {
                assert!(put(&c, &i.to_string(), &path));
                if let Some(hit) = c.get(&i.to_string(), false, "GET").unwrap() {
                    same_file(hit.file, &path);
                }
            }));
        }
        for _ in 0..20 {
            let c = Arc::clone(&c);
            work.push(scope.spawn(move || c.prune().unwrap()));
        }
        for t in work {
            t.join().unwrap();
        }
    });
    c.prune().unwrap();
    assert!(
        fs::read_dir(&c.blobs)
            .unwrap()
            .map(|e| e.unwrap().metadata().unwrap().len())
            .sum::<u64>()
            <= c.max_bytes
    );
    {
        let db = c.db.lock().unwrap();
        let mut q = db.prepare("SELECT filename,size FROM responses").unwrap();
        for row in q
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .unwrap()
        {
            let (name, size) = row.unwrap();
            let mut f = File::open(c.blobs.join(&name)).unwrap();
            assert_eq!(f.metadata().unwrap().len(), u64::try_from(size).unwrap());
            assert_eq!(copy_hash(&mut f, None).unwrap().0, name);
        }
        assert!(db.is_autocommit());
    }
    for (i, path) in paths.iter().enumerate() {
        let key = format!("final-{i}");
        assert!(put(&c, &key, path));
        same_file(c.get(&key, false, "GET").unwrap().unwrap().file, path);
    }
}

#[test]
fn identical_body_keeps_existing_inode_and_distinct_response_headers() {
    use std::os::unix::fs::MetadataExt;
    let tmp = tempfile::tempdir().unwrap();
    let c = cache(tmp.path(), 50 << 30);
    assert!(put(&c, "first", &svg()));
    let first = c.get("first", false, "GET").unwrap().unwrap();
    let before = first.file.metadata().unwrap();
    // Proxelar already spooled the response. Even a temporary second copy
    // would change the cache directory, including one unlinked immediately.
    let directory = File::open(tmp.path()).unwrap();
    directory.set_modified(UNIX_EPOCH).unwrap();
    assert!(
        c.put(
            "second",
            200,
            &[("Content-Type".into(), "image/svg+xml".into())],
            &mut File::open(svg()).unwrap(),
            "GET"
        )
        .unwrap()
    );
    assert_eq!(
        directory.metadata().unwrap().modified().unwrap(),
        UNIX_EPOCH
    );
    let second = c.get("second", false, "GET").unwrap().unwrap();
    let after = second.file.metadata().unwrap();
    assert_eq!(
        (before.ino(), before.mtime(), before.mtime_nsec()),
        (after.ino(), after.mtime(), after.mtime_nsec())
    );
    assert_eq!(
        second.headers,
        vec![
            ("Content-Type".into(), "image/svg+xml".into()),
            ("Content-Length".into(), before.len().to_string())
        ]
    );
    same_file(second.file, &svg());
    assert_eq!(db_count(&c), 2);
    // Multiple request keys sharing one body consume disk space only once.
    assert_eq!(c.totals(), (before.len(), 1));
    c.prune().unwrap();
    assert_eq!(c.totals(), (before.len(), 1));
}

#[test]
fn prune_removes_killed_writer_file_but_keeps_live_process_lock() {
    use std::os::unix::process::CommandExt;
    struct Writer(std::process::Child);
    impl Drop for Writer {
        fn drop(&mut self) {
            // Keep a failed assertion from leaving uv's Python child alive.
            if self.0.try_wait().is_ok_and(|status| status.is_some()) {
                return;
            }
            unsafe {
                libc::kill(-(self.0.id() as i32), libc::SIGKILL);
            }
            let _ = self.0.wait();
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let c = cache(tmp.path(), 50 << 30);
    // A real subprocess owns the advisory lock. SIGKILL releases kernel state;
    // no PID-age guesses or mocked lock results substitute for that contract.
    let mut child=Writer(Command::new("uv").args(["run","--no-project","python","-u","-c", "import fcntl,os,sys,tempfile,shutil\nf=tempfile.NamedTemporaryFile(dir=sys.argv[1],prefix='.tmp-',delete=False)\nfcntl.flock(f,fcntl.LOCK_EX)\nwith open(sys.argv[2],'rb') as src: shutil.copyfileobj(src,f,131072)\nf.flush();print(os.getpid(),f.name,flush=True);sys.stdin.read()"])
        .arg(&c.root).arg(svg()).process_group(0).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap());
    let mut reader = BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let (writer_pid, path) = line.trim().split_once(' ').unwrap();
    let writer_pid = writer_pid.parse::<i32>().unwrap();
    let path = PathBuf::from(path);
    assert!(path.exists());
    same_file(File::open(&path).unwrap(), &svg());
    c.prune().unwrap();
    same_file(File::open(&path).unwrap(), &svg());
    // uv is a launcher, not the process holding the lock. Waiting for it after
    // killing the actual writer proves the writer has exited and been reaped.
    assert_eq!(unsafe { libc::kill(writer_pid, libc::SIGKILL) }, 0);
    assert!(!child.0.wait().unwrap().success());
    c.prune().unwrap();
    assert!(!path.exists());
}

#[test]
fn completed_capture_and_optional_origin_restrictions_remain_separate() {
    let fields = |k: &str, v: &str| vec![(k.into(), v.into())];
    let now = 1_800_000_000.0;
    for value in [
        "private",
        "no-cache",
        "no-store",
        "max-age=0",
        "max-age=60,max-age=600",
        "max-age=3600,s-maxage=0",
    ] {
        let h = fields("Cache-Control", value);
        assert!(expiry(&h, now, DAY, false, 200) >= now + DAY);
        assert_eq!(expiry(&h, now, DAY, true, 200), now);
    }
    let h = vec![
        ("Cache-Control".into(), "max-age=600".into()),
        ("Cache-Control".into(), "public".into()),
    ];
    assert_eq!(expiry(&h, now, DAY, true, 200), now + 600.0);
    for url in [
        "https://httpbingo.org/get?sig=expired&se=2020-01-01T00%3A00%3A00Z",
        "https://httpbingo.org/get?X-Amz-Signature=expired&X-Amz-Date=20200101T000000Z&X-Amz-Expires=60",
        "https://httpbingo.org/get?X-Goog-Signature=expired&X-Goog-Date=20200101T000000Z&X-Goog-Expires=60",
        "https://httpbingo.org/get?GoogleAccessId=public-test&Signature=expired&Expires=1",
    ] {
        let h = fields("Location", url);
        assert!(expiry(&h, now, DAY, false, 302) >= now + DAY);
        assert!(redirect_expiry(&h, now, 302) <= now);
        assert!(expiry(&h, now, DAY, true, 302) <= now);
    }
    assert!(!complete_response(
        200,
        &fields("Content-Length", "300"),
        100,
        "GET"
    ));
    assert!(!complete_response(
        206,
        &fields("Content-Range", "bytes 0-99/50"),
        100,
        "GET"
    ));
    assert!(complete_response(
        206,
        &fields("Content-Range", "bytes 100-199/200"),
        100,
        "GET"
    ));
    assert!(complete_response(
        200,
        &fields("Content-Length", "300"),
        0,
        "HEAD"
    ));
    assert!(!complete_response(204, &[], 1, "GET"));
    assert!(response_headers(&fields("Content-Length", "0"), 0, "GET", 204).is_empty());
    let tmp = tempfile::tempdir().unwrap();
    let forced = cache(tmp.path(), 50 << 30);
    assert!(
        forced
            .put(
                "private",
                200,
                &fields("Cache-Control", "no-store"),
                &mut File::open(svg()).unwrap(),
                "GET"
            )
            .unwrap()
    );
    drop(forced);
    let strict = Cache::new(tmp.path(), 50 << 30, DAY, true).unwrap();
    assert!(strict.get("private", false, "GET").unwrap().is_none());
    // Offline mode may reuse expired public data, but must preserve the same
    // isolation policy when reading entries created before respect-headers.
    assert!(strict.get("private", true, "GET").unwrap().is_none());
    assert!(
        !strict
            .put(
                "new-private",
                200,
                &fields("Cache-Control", "no-store"),
                &mut File::open(svg()).unwrap(),
                "GET"
            )
            .unwrap()
    );
    assert!(
        !strict
            .put(
                "bad",
                200,
                &fields("Content-Length", "1"),
                &mut File::open(svg()).unwrap(),
                "GET"
            )
            .unwrap()
    );
    assert!(strict.get("bad", false, "GET").unwrap().is_none());
}

#[test]
fn signed_credentials_do_not_expire_saved_redirect_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let forced = cache(tmp.path(), 50 << 30);
    let fields = vec![(
        "Location".into(),
        "https://httpbingo.org/get?sig=expired&se=2020-01-01T00%3A00%3A00Z".into(),
    )];
    assert!(
        forced
            .put(
                "redirect",
                307,
                &fields,
                &mut File::open(svg()).unwrap(),
                "GET"
            )
            .unwrap()
    );
    assert!(forced.get("redirect", false, "GET").unwrap().is_some());
    assert!(redirect_expiry(&fields, epoch(), 307) <= epoch());
    assert!(forced.get("redirect", true, "GET").unwrap().is_some());
}

#[test]
fn signed_deadline_matches_python_datetime_microsecond_rounding() {
    // Exact Python datetime.fromisoformat(...).timestamp() results, including
    // the real live-test failure. No tolerance may extend a credential's life.
    for (date, expected) in [
        ("2026-12-01T08:12:59.822713Z", 1796112779.822713),
        ("2026-12-01T08:12:59.822713999Z", 1796112779.822713),
        ("1969-12-31T23:59:59.999999999Z", -0.000001),
        ("3000-01-01T00:00:00.123456Z", 32503680000.123455),
        ("9999-12-31T23:59:59.999999Z", 253402300800.0),
    ] {
        let fields = vec![(
            "Location".into(),
            format!("https://httpbingo.org/get?sig=expired&se={date}"),
        )];
        assert_eq!(expiry(&fields, -1e12, 1e15, true, 302), expected, "{date}");
    }
}

#[test]
fn prune_ranks_shared_bodies_once_without_rebuilding_a_scratch_database() {
    let tmp = tempfile::tempdir().unwrap();
    let source = svg();
    let c = cache(tmp.path(), source.metadata().unwrap().len());
    assert!(put(&c, "old-alias", &source));
    let mut staged = c.stage().unwrap();
    let bytes = fs::read(&source).unwrap();
    staged.write_all(&bytes[1..]).unwrap();
    assert!(
        c.put_staged("middle", 200, &[], &mut staged, "GET")
            .unwrap()
    );
    assert!(put(&c, "recent-alias", &source));

    // A scratch file changes the directory timestamp even if deleted before
    // prune returns. Removing an evicted body changes only the bodies directory.
    let root = File::open(tmp.path()).unwrap();
    root.set_modified(UNIX_EPOCH + Duration::from_secs(1000000000))
        .unwrap();
    let before = root.metadata().unwrap().modified().unwrap();
    c.prune().unwrap();
    assert_eq!(root.metadata().unwrap().modified().unwrap(), before);
    assert_eq!(c.totals(), (bytes.len() as u64, 1));
    assert_eq!(db_count(&c), 2);
    assert!(c.get("middle", true, "GET").unwrap().is_none());
    for key in ["old-alias", "recent-alias"] {
        same_file(c.get(key, true, "GET").unwrap().unwrap().file, &source);
    }
}

#[test]
fn repeated_prunes_follow_replacements_hits_and_external_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let fixture = fs::read(svg()).unwrap();
    let c = cache(tmp.path(), 20);
    let save = |cache: &Cache, key: &str, start: usize| {
        let mut staged = cache.stage().unwrap();
        staged.write_all(&fixture[start..start + 10]).unwrap();
        assert!(cache.put_staged(key, 200, &[], &mut staged, "GET").unwrap());
    };
    save(&c, "first", 0);
    save(&c, "second", 10);
    c.prune().unwrap();
    assert_eq!(c.totals(), (20, 2));

    // Both a hit and a new row must affect the next eviction.
    assert!(c.get("first", true, "GET").unwrap().is_some());
    save(&c, "third", 20);
    c.prune().unwrap();
    assert!(c.get("second", true, "GET").unwrap().is_none());
    assert!(c.get("first", true, "GET").unwrap().is_some());
    assert!(c.get("third", true, "GET").unwrap().is_some());

    // Replacing the last reference must free its old body even when
    // the replacement is a new alias of an existing response.
    save(&c, "first", 20);
    c.prune().unwrap();
    assert_eq!(c.totals(), (10, 1));
    assert_eq!(fs::read_dir(&c.blobs).unwrap().count(), 1);
    assert_eq!(db_count(&c), 2);

    let peer = cache(tmp.path(), 20);
    save(&peer, "third", 30);
    c.prune().unwrap();
    assert_eq!(c.totals(), (20, 2));
    let mut replay = c.get("third", true, "GET").unwrap().unwrap();
    let mut bytes = Vec::new();
    replay.file.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, &fixture[30..40]);

    // The metadata is unchanged, but an independently removed file
    // must still be detected and its row discarded.
    let digest = hex::encode(Sha256::digest(&fixture[20..30]));
    fs::remove_file(c.blobs.join(digest)).unwrap();
    c.prune().unwrap();
    assert_eq!(c.totals(), (10, 1));
    assert_eq!(db_count(&c), 1);
    assert!(c.get("first", true, "GET").unwrap().is_none());
}
