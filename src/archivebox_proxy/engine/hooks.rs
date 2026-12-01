//! Durable navigation hooks. Commands run literally, with bounded output and owned process groups.
use crate::cache::{Cache, epoch};
use anyhow::{Context, Result, bail};
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::{self, OpenOptions},
    io::Write,
    os::{
        fd::OwnedFd,
        unix::{net::UnixStream, process::ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::{ExitStatus, Stdio},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::AsyncReadExt,
    process::{Child, Command},
};
use tokio_util::sync::CancellationToken;

const LOG_LIMIT: usize = 16 * 1024 * 1024;
static LOG_LOCK: Mutex<()> = Mutex::new(());

pub fn append_log(path: &Path, mut data: &[u8], sync: bool) -> Result<()> {
    // A process can have several producers. Rotation and append must remain one
    // operation so an in-flight writer never appends to an already rotated file.
    let _guard = LOG_LOCK
        .lock()
        .map_err(|_| anyhow::anyhow!("Log mutex poisoned"))?;
    let previous = path.with_file_name(format!(
        "{}.previous{}",
        path.file_stem().unwrap_or_default().to_string_lossy(),
        path.extension()
            .map(|ext| format!(".{}", ext.to_string_lossy()))
            .unwrap_or_default()
    ));
    while !data.is_empty() {
        let size = match fs::metadata(path) {
            Ok(metadata) => metadata.len(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => 0,
            Err(error) => return Err(error.into()),
        };
        // Normal callers send <=64 KiB chunks; split larger writes too so no
        // single producer can defeat the disk bound with one oversized message.
        let count = data.len().min(LOG_LIMIT);
        if size > 0 && size.saturating_add(count as u64) > LOG_LIMIT as u64 {
            fs::rename(path, &previous)?;
        }
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        file.write_all(&data[..count])?;
        if sync {
            file.sync_all()?;
        }
        data = &data[count..];
    }
    Ok(())
}

pub struct HookRunner {
    cache: Arc<Cache>,
    commands: Vec<Vec<String>>,
    env: HashMap<String, String>,
    cwd: Option<PathBuf>,
}

impl HookRunner {
    pub fn new(
        cache: Arc<Cache>,
        commands: Vec<Vec<String>>,
        env: HashMap<String, String>,
        cwd: Option<PathBuf>,
    ) -> Self {
        Self {
            cache,
            commands,
            env,
            cwd,
        }
    }

    async fn recover(&self) -> Result<()> {
        let cache = self.cache.clone();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let db = cache
                .db
                .lock()
                .map_err(|_| anyhow::anyhow!("Cache mutex poisoned"))?;
            let mut statement =
                db.prepare("SELECT url,error FROM queue WHERE error LIKE 'claimed by %'")?;
            let claims: Vec<(String, String)> = statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            drop(statement);
            for (url, error) in claims {
                let Some(pid) = error
                    .strip_prefix("claimed by ")
                    .and_then(|pid| pid.parse::<i32>().ok())
                    .filter(|pid| *pid > 0)
                else {
                    continue;
                };
                // Only claims whose owner vanished before launching are safe to
                // repeat. Started hooks stay submitted for manual crash review.
                if unsafe { libc::kill(pid, 0) } == -1
                    && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                {
                    db.execute(
                        "UPDATE queue SET submitted=NULL,error=NULL WHERE url=? AND error=?",
                        params![url, error],
                    )?;
                }
            }
            Ok(())
        })
        .await?
    }

    async fn claim(&self) -> Result<Option<String>> {
        let cache = self.cache.clone();
        tokio::task::spawn_blocking(move || -> Result<Option<String>> {
            let db = cache.db.lock().map_err(|_| anyhow::anyhow!("Cache mutex poisoned"))?;
            // One atomic statement claims the next URL across independent proxy
            // processes without racing a SELECT against a later UPDATE.
            Ok(db.query_row("UPDATE queue SET submitted=?,error=? WHERE url=(SELECT url FROM queue WHERE submitted IS NULL AND due<=? ORDER BY due LIMIT 1) RETURNING url",
                params![epoch(), format!("claimed by {}", std::process::id()), epoch()], |row| row.get(0)).optional()?)
        }).await?
    }

    async fn finish(&self, url: &str, error: Option<String>, release: bool) -> Result<()> {
        let cache = self.cache.clone();
        let url = url.to_owned();
        tokio::task::spawn_blocking(move || -> Result<()> {
            let db = cache
                .db
                .lock()
                .map_err(|_| anyhow::anyhow!("Cache mutex poisoned"))?;
            db.execute(
                if release {
                    "UPDATE queue SET error=?,submitted=NULL WHERE url=?"
                } else {
                    "UPDATE queue SET error=? WHERE url=?"
                },
                params![error, url],
            )?;
            Ok(())
        })
        .await?
    }

    async fn report(&self, mut event: Value) -> Result<()> {
        event["time"] = json!(epoch());
        let mut data = serde_json::to_vec(&event)?;
        data.push(b'\n');
        let path = self.cache.root.join("hooks.jsonl");
        tokio::task::spawn_blocking(move || append_log(&path, &data, true)).await?
    }

    async fn execute(&self, url: &str, shutdown: &CancellationToken) -> Result<()> {
        let mut started = false;
        let mut interrupted = false;
        let mut current: Option<Vec<String>> = None;
        let mut returncode: Option<i32> = None;
        let result: Result<()> = async {
            for template in &self.commands {
                if shutdown.is_cancelled() {
                    interrupted = true;
                    break;
                }
                let argv: Vec<String> = template
                    .iter()
                    .map(|arg| arg.replace("{url}", url))
                    .collect();
                current = Some(argv.clone());
                returncode = None;
                let program = argv.first().context("Hook command is empty")?;
                self.report(json!({"url":url,"command":argv,"event":"start"}))
                    .await?;
                if shutdown.is_cancelled() {
                    interrupted = true;
                    break;
                }
                self.finish(
                    url,
                    Some("started; inspect hooks.jsonl before resubmitting".into()),
                    false,
                )
                .await?;
                started = true;
                let (reader, writer) = UnixStream::pair()?;
                reader.set_nonblocking(true)?;
                let reader = tokio::net::UnixStream::from_std(reader)?;
                let mut command = Command::new(program);
                command
                    .args(&argv[1..])
                    .env_clear()
                    .envs(&self.env)
                    .stdin(Stdio::null())
                    .stdout(Stdio::from(OwnedFd::from(writer.try_clone()?)))
                    .stderr(Stdio::from(OwnedFd::from(writer)))
                    .kill_on_drop(true);
                if let Some(cwd) = &self.cwd {
                    command.current_dir(cwd);
                }
                // setsid gives each hook the same independent session/group as
                // the prior CLI. This closure performs only async-signal-safe
                // work between fork and exec; no allocations or locks occur.
                unsafe {
                    command.pre_exec(|| {
                        if libc::setsid() == -1 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
                // Tokio spawn is synchronous: cancellation cannot lose ownership
                // of a child between creating its process and receiving its handle.
                let mut child = command
                    .spawn()
                    .with_context(|| format!("Starting hook {program}"))?;
                let pid = child.id().context("Hook process has no PID")?;
                drop(command);
                let mut output = tokio::spawn(drain(reader, self.cache.root.join("hooks.log")));
                let mut output_done = false;
                let waited: Result<Option<ExitStatus>> = loop {
                    tokio::select! {
                        _ = shutdown.cancelled() => { interrupted = true; break Ok(None); },
                        status = child.wait() => break status.map(Some).map_err(Into::into),
                        drained = &mut output, if !output_done => {
                            output_done = true;
                            match drained {
                                Ok(Ok(())) => {},
                                Ok(Err(error)) => break Err(error),
                                Err(error) => break Err(error.into()),
                            }
                        },
                    }
                };
                // Always stop the original group, even after a successful leader
                // exit: descendants may still hold output descriptors or sockets.
                let cleanup = stop_process(&mut child, pid).await;
                if !output_done {
                    match tokio::time::timeout(Duration::from_secs(1), &mut output).await {
                        Ok(Ok(Ok(()))) => {}
                        Ok(Ok(Err(error))) => {
                            cleanup?;
                            return Err(error);
                        }
                        Ok(Err(error)) => {
                            cleanup?;
                            return Err(error.into());
                        }
                        Err(_) => {
                            tracing::warn!(
                                "Hook descendant kept output open after process-group cleanup"
                            );
                            output.abort();
                            let _ = output.await;
                        }
                    }
                }
                let status = waited?.or(cleanup?);
                returncode = status.map(exit_code);
                if interrupted {
                    break;
                }
                let code = returncode.context("Hook exited without a status")?;
                self.report(json!({"url":url,"command":argv,"event":"finish","returncode":code}))
                    .await?;
                if code != 0 {
                    bail!("hook exited {code}: {program}");
                }
            }
            Ok(())
        }
        .await;
        let error = if interrupted {
            if let Err(error) = self.report(json!({"url":url,"command":current,"event":"interrupted","returncode":returncode})).await {
                tracing::error!(%error, "Could not record interrupted hook");
            }
            started.then(|| "interrupted; inspect hooks.jsonl before resubmitting".to_owned())
        } else if let Err(error) = &result {
            tracing::error!(%url, %error, "Hook failed");
            if let Err(report_error) = self
                .report(json!({"url":url,"event":"error","error":error.to_string()}))
                .await
            {
                tracing::error!(error=%report_error, "Could not record hook failure");
            }
            Some(error.to_string())
        } else {
            None
        };
        self.finish(url, error.clone(), !started && error.is_none())
            .await?;
        result
    }

    pub async fn run(self, shutdown: CancellationToken) -> Result<()> {
        if self.commands.is_empty() {
            shutdown.cancelled().await;
            return Ok(());
        }
        if let Err(error) = self.recover().await {
            tracing::error!(%error, "Could not recover hook claims");
        }
        while !shutdown.is_cancelled() {
            match self.claim().await {
                Ok(Some(url)) => {
                    if let Err(error) = self.execute(&url, &shutdown).await {
                        tracing::error!(%error, "Hook queue execution failed");
                    }
                    continue;
                }
                Ok(None) => {}
                Err(error) => tracing::error!(%error, "Could not claim queued hook"),
            }
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tokio::time::sleep(Duration::from_millis(250)) => {},
            }
        }
        Ok(())
    }
}

fn exit_code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| -status.signal().unwrap_or(1))
}

async fn drain(mut reader: tokio::net::UnixStream, path: PathBuf) -> Result<()> {
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return Ok(());
        }
        let path = path.clone();
        let data = buffer[..count].to_vec();
        // Backpressure bounds output memory independently of a hook's verbosity;
        // slow log storage never accumulates a queue of chunks in RAM.
        tokio::task::spawn_blocking(move || append_log(&path, &data, false)).await??;
    }
}

fn signal_group(pid: u32, signal: libc::c_int) -> Result<()> {
    if unsafe { libc::kill(-(pid as i32), signal) } == -1 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error.into());
        }
    }
    Ok(())
}

async fn stop_process(child: &mut Child, pid: u32) -> Result<Option<ExitStatus>> {
    let term = signal_group(pid, libc::SIGTERM);
    let waited = tokio::time::timeout(Duration::from_secs(10), child.wait()).await;
    // Even a reaped leader does not prove that its group is empty. SIGKILL is
    // unconditional so a TERM-ignoring grandchild cannot outlive a hook.
    let kill = signal_group(pid, libc::SIGKILL);
    term?;
    kill?;
    match waited {
        Ok(status) => Ok(Some(status?)),
        Err(_) => Ok(Some(
            tokio::time::timeout(Duration::from_secs(10), child.wait()).await??,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::Read;

    #[test]
    fn rotated_logs_keep_two_bounded_files() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("hooks.log");
        let chunk = vec![b'x'; 64 * 1024];
        for _ in 0..(LOG_LIMIT / chunk.len() + 1) {
            append_log(&path, &chunk, false)?;
        }
        assert_eq!(fs::metadata(&path)?.len(), chunk.len() as u64);
        assert_eq!(
            fs::metadata(directory.path().join("hooks.previous.log"))?.len(),
            LOG_LIMIT as u64
        );
        for file in [path, directory.path().join("hooks.previous.log")] {
            let mut file = fs::File::open(file)?;
            let mut buffer = [0; 64 * 1024];
            loop {
                let count = file.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                assert!(buffer[..count].iter().all(|byte| *byte == b'x'));
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn real_curl_hook_claims_and_finishes_durable_queue() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let cache = Arc::new(Cache::new(directory.path(), 1024 * 1024, 86400.0, false)?);
        let url = "https://news.ycombinator.com/y18.svg";
        cache
            .db
            .lock()
            .unwrap()
            .execute("INSERT INTO queue(url,due) VALUES (?,0)", [url])?;
        let output = directory.path().join("captured.svg");
        let commands = vec![vec![
            "curl".into(),
            "--fail-with-body".into(),
            "--silent".into(),
            "--show-error".into(),
            "--max-time".into(),
            "15".into(),
            "--output".into(),
            output.to_string_lossy().into_owned(),
            "{url}".into(),
        ]];
        let runner = HookRunner::new(cache.clone(), commands, std::env::vars().collect(), None);
        assert_eq!(runner.claim().await?.as_deref(), Some(url));
        assert_eq!(runner.claim().await?, None);
        runner.execute(url, &CancellationToken::new()).await?;
        let body = fs::read(output)?;
        assert_eq!(body.len(), 315);
        assert_eq!(
            hex::encode(Sha256::digest(&body)),
            "e1b6622b6ea15f1f48dfda6e720265cd426981d2a7ae1f9d7ddeb8409897c6ff"
        );
        assert!(String::from_utf8(body)?.contains("<svg"));
        let (submitted, error): (Option<f64>, Option<String>) =
            cache.db.lock().unwrap().query_row(
                "SELECT submitted,error FROM queue WHERE url=?",
                [url],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?;
        assert!(submitted.is_some());
        assert_eq!(error, None);
        let events: Vec<Value> = fs::read_to_string(directory.path().join("hooks.jsonl"))?
            .lines()
            .map(serde_json::from_str)
            .collect::<serde_json::Result<_>>()?;
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["event"], "start");
        assert_eq!(events[1]["event"], "finish");
        assert_eq!(events[1]["returncode"], 0);
        Ok(())
    }
}
