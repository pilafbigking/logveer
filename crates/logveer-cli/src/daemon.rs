//! Shared index for the command line.
//!
//! `logveer overview / page / count / clues / call` would each re-read and
//! re-index the logs: minutes per call on GB-sized files. Instead they hand
//! the call to a background `logveer` process that keeps the same cache as the
//! MCP server (last two analyses and their diffs) and answers over a Unix
//! socket in a private per-user folder. The first call starts it; it exits
//! after 15 idle minutes. Replies are exactly what `mcp::Server::call` returns.
//!
//! Falls back to running in this process when the background process cannot
//! be reached, on Windows, or with `LOGVEER_NO_DAEMON=1`.

use crate::mcp::Server;
use serde_json::Value;

/// Runs one tool, through the background process when possible.
pub fn call(name: &str, args: &Value) -> Result<String, String> {
    if std::env::var_os("LOGVEER_NO_DAEMON").is_none() {
        #[cfg(unix)]
        if let Some(r) = unix::call(name, &absolute_paths(args)) {
            return r;
        }
    }
    Server::default().call(name, args)
}

/// The background process: `logveer __daemon`.
pub fn serve() -> Result<(), String> {
    #[cfg(unix)]
    {
        unix::serve()
    }
    #[cfg(not(unix))]
    {
        Err("the background index is only available on macOS and Linux".into())
    }
}

/// `good_paths` / `bad_path` made absolute: the background process has its own
/// working directory.
fn absolute_paths(args: &Value) -> Value {
    let abs = |v: &Value| match v.as_str() {
        Some(p) => Value::String(
            std::path::absolute(p).map_or_else(|_| p.to_owned(), |x| x.display().to_string()),
        ),
        None => v.clone(),
    };
    let mut v = args.clone();
    if let Some(a) = v.get_mut("good_paths").and_then(Value::as_array_mut) {
        for p in a.iter_mut() {
            *p = abs(p);
        }
    }
    if let Some(p) = v.get_mut("bad_path") {
        *p = abs(p);
    }
    v
}

#[cfg(unix)]
mod unix {
    use super::Server;
    use serde_json::{Value, json};
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    /// Idle time before the process exits: 15 minutes, or
    /// `LOGVEER_DAEMON_IDLE_SECS` (tests).
    fn idle() -> Duration {
        let secs = std::env::var("LOGVEER_DAEMON_IDLE_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(15 * 60);
        Duration::from_secs(secs)
    }
    const START_WAIT: Duration = Duration::from_secs(5);

    /// `<runtime or temp dir>/logveer-<user>/v<version>.sock`; the folder is
    /// created 0700 and must belong to the user who owns `$HOME`.
    fn socket_path() -> Option<PathBuf> {
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let user = std::env::var("USER").unwrap_or_else(|_| "user".into());
        let user: String = user
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        let dir = base.join(format!("logveer-{user}"));
        if !dir.exists() {
            std::fs::DirBuilder::new().mode(0o700).create(&dir).ok()?;
        }
        let meta = std::fs::symlink_metadata(&dir).ok()?;
        let home = std::fs::metadata(std::env::var_os("HOME")?).ok()?;
        if !meta.is_dir() || meta.uid() != home.uid() || meta.permissions().mode() & 0o077 != 0 {
            return None;
        }
        Some(dir.join(format!("v{}.sock", env!("CARGO_PKG_VERSION"))))
    }

    /// `None`: the background process is not usable; run in this process.
    pub fn call(name: &str, args: &Value) -> Option<Result<String, String>> {
        let path = socket_path()?;
        let stream = match UnixStream::connect(&path) {
            Ok(s) => s,
            Err(_) => {
                let exe = std::env::current_exe().ok()?;
                std::process::Command::new(exe)
                    .arg("__daemon")
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .ok()?;
                let t = Instant::now();
                loop {
                    if let Ok(s) = UnixStream::connect(&path) {
                        break s;
                    }
                    if t.elapsed() > START_WAIT {
                        return None;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        };
        request(stream, name, args)
    }

    fn request(mut stream: UnixStream, name: &str, args: &Value) -> Option<Result<String, String>> {
        let msg = json!({"tool": name, "args": args});
        writeln!(stream, "{msg}").ok()?;
        stream.flush().ok()?;
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).ok()?;
        let v: Value = serde_json::from_str(&line).ok()?;
        if let Some(t) = v.get("ok").and_then(Value::as_str) {
            return Some(Ok(t.to_owned()));
        }
        v.get("err")
            .and_then(Value::as_str)
            .map(|e| Err(e.to_owned()))
    }

    pub fn serve() -> Result<(), String> {
        let path = socket_path().ok_or("no private folder for the socket")?;
        let listener = match UnixListener::bind(&path) {
            Ok(l) => l,
            Err(_) if UnixStream::connect(&path).is_ok() => return Ok(()), // already running
            Err(_) => {
                let _ = std::fs::remove_file(&path); // stale socket of a dead process
                UnixListener::bind(&path).map_err(|e| format!("{}: {e}", path.display()))?
            }
        };
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let mut server = Server::default();
        let mut last = Instant::now();
        let idle = idle();
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = handle(&mut server, stream);
                    last = Instant::now();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if last.elapsed() > idle {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(50)),
            }
        }
        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    fn handle(server: &mut Server, stream: UnixStream) -> std::io::Result<()> {
        stream.set_nonblocking(false)?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let v: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
        let name = v.get("tool").and_then(Value::as_str).unwrap_or("");
        let args = v.get("args").cloned().unwrap_or(json!({}));
        let reply = match server.call(name, &args) {
            Ok(t) => json!({"ok": t}),
            Err(e) => json!({"err": e}),
        };
        let mut w = stream;
        writeln!(w, "{reply}")?;
        w.flush()
    }
}
