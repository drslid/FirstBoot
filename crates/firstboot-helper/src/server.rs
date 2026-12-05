//! The daemon: one Unix socket, one thread per connection, every request checked before anything runs.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use base64::Engine;

use crate::allow::{self, Plan, MAX_STDIN};
use crate::audit::{Audit, Record};
use crate::exec::{self, Limits};
use crate::identity::{peer_uid, IdentityMap, MCP_USER, PANEL_USER};
use crate::proto::{Request, Response, MAX_REQUEST};
use crate::Identity;

pub const SOCKET: &str = "/run/firstboot/helper.sock";
pub const LOG: &str = "/var/log/firstboot/helper.log";
pub const FIRSTBOOT_BIN: &str = "/usr/local/bin/firstboot";
pub const GROUP: &str = "firstboot-helper";

pub enum IdentitySource {
    /// Read `/etc/passwd` for each connection: the two service users may be created after the helper starts.
    Passwd {
        file: PathBuf,
        panel: String,
        mcp: String,
    },
    Fixed(IdentityMap),
}

pub struct Config {
    pub socket: PathBuf,
    pub log: PathBuf,
    /// The command to run. Production uses [`FIRSTBOOT_BIN`]; tests use a script.
    pub firstboot_bin: PathBuf,
    /// Where the command starts: a folder that holds nothing, so that a relative word can never name a file.
    pub cwd: PathBuf,
    pub identities: IdentitySource,
    /// The group that may reach the socket (and its folder). `None` leaves both with their owner's group.
    pub group: Option<String>,
    pub group_file: PathBuf,
    pub timeout: Duration,
    pub long_timeout: Duration,
    pub max_stdout: usize,
    pub max_running: usize,
    pub max_connections: usize,
}

impl Config {
    pub fn production() -> Self {
        Self {
            socket: SOCKET.into(),
            log: LOG.into(),
            firstboot_bin: FIRSTBOOT_BIN.into(),
            cwd: "/run/firstboot".into(),
            identities: IdentitySource::Passwd {
                file: "/etc/passwd".into(),
                panel: PANEL_USER.into(),
                mcp: MCP_USER.into(),
            },
            group: Some(GROUP.into()),
            group_file: "/etc/group".into(),
            timeout: Duration::from_secs(60),
            long_timeout: Duration::from_secs(900),
            max_stdout: 1024 * 1024,
            max_running: 4,
            max_connections: 16,
        }
    }
}

#[derive(Default)]
struct Slots {
    running: usize,
    groups: HashSet<&'static str>,
}

/// A place among the running commands. Dropping it frees the place.
struct Slot<'a> {
    helper: &'a Helper,
    group: Option<&'static str>,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut s = self.helper.slots.lock().unwrap_or_else(|e| e.into_inner());
        s.running -= 1;
        if let Some(g) = self.group {
            s.groups.remove(g);
        }
    }
}

pub struct Helper {
    cfg: Config,
    audit: Audit,
    slots: Mutex<Slots>,
    connections: AtomicUsize,
}

fn gid_of(group_file: &Path, name: &str) -> Option<u32> {
    std::fs::read_to_string(group_file)
        .ok()?
        .lines()
        .find_map(|l| {
            let mut f = l.split(':');
            (f.next() == Some(name))
                .then(|| f.nth(1)?.parse().ok())
                .flatten()
        })
}

/// One line to the client. A client that went away is not our problem.
fn send(mut stream: &UnixStream, r: &Response) {
    let mut line =
        serde_json::to_string(r).unwrap_or_else(|_| r#"{"refused":"internal error"}"#.into());
    line.push('\n');
    let _ = stream
        .write_all(line.as_bytes())
        .and_then(|_| stream.flush());
}

fn read_request(stream: &UnixStream) -> Result<Request, String> {
    let mut line = Vec::new();
    let mut r = BufReader::new(stream.take(MAX_REQUEST as u64 + 1));
    r.read_until(b'\n', &mut line)
        .map_err(|_| "the request did not arrive".to_string())?;
    if line.len() > MAX_REQUEST {
        return Err("the request is too large".into());
    }
    serde_json::from_slice(&line).map_err(|_| "the request is not valid".to_string())
}

fn decode_stdin(b64: &str) -> Result<Vec<u8>, String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| "the input is not valid base64")?;
    if bytes.len() > MAX_STDIN {
        return Err("the input is too large".into());
    }
    if bytes.contains(&0) || std::str::from_utf8(&bytes).is_err() {
        return Err("the input is not text".into());
    }
    Ok(bytes)
}

/// What happened to one request, for the log.
struct Done {
    response: Response,
    outcome: &'static str,
    exit: Option<i32>,
    reason: Option<String>,
}

impl Done {
    fn refused(reason: impl Into<String>) -> Self {
        let reason = reason.into();
        Self {
            response: Response::refused(reason.clone()),
            outcome: "refused",
            exit: None,
            reason: Some(reason),
        }
    }

    fn busy(reason: &str) -> Self {
        Self {
            response: Response::busy(reason),
            outcome: "busy",
            exit: None,
            reason: Some(reason.into()),
        }
    }
}

impl Helper {
    pub fn new(cfg: Config) -> Arc<Self> {
        let audit = Audit::new(&cfg.log);
        Arc::new(Self {
            cfg,
            audit,
            slots: Mutex::default(),
            connections: AtomicUsize::new(0),
        })
    }

    pub fn audit_path(&self) -> &Path {
        self.audit.path()
    }

    fn identities(&self) -> IdentityMap {
        match &self.cfg.identities {
            IdentitySource::Fixed(m) => m.clone(),
            IdentitySource::Passwd { file, panel, mcp } => IdentityMap::from_passwd(
                &std::fs::read_to_string(file).unwrap_or_default(),
                panel,
                mcp,
            ),
        }
    }

    /// Creates the socket: its folder `0750` and the socket `0660`, both for the helper's group.
    pub fn bind(&self) -> Result<UnixListener> {
        let sock = &self.cfg.socket;
        let dir = sock.parent().context("the socket needs a folder")?;
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        std::fs::create_dir_all(&self.cfg.cwd)
            .with_context(|| format!("creating {}", self.cfg.cwd.display()))?;
        let gid = match &self.cfg.group {
            Some(name) => Some(
                gid_of(&self.cfg.group_file, name)
                    .with_context(|| format!("the group `{name}` does not exist"))?,
            ),
            None => None,
        };
        let own = |p: &Path, mode: u32| -> Result<()> {
            if let Some(g) = gid {
                rustix::fs::chown(p, None, Some(rustix::fs::Gid::from_raw(g)))
                    .with_context(|| format!("chown {}", p.display()))?;
            }
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
                .with_context(|| format!("chmod {}", p.display()))
        };
        own(dir, 0o750)?;
        if let Ok(m) = std::fs::symlink_metadata(sock) {
            anyhow::ensure!(
                m.file_type().is_socket(),
                "{} exists and is not a socket",
                sock.display()
            );
            std::fs::remove_file(sock)?;
        }
        let listener =
            UnixListener::bind(sock).with_context(|| format!("binding {}", sock.display()))?;
        own(sock, 0o660)?;
        Ok(listener)
    }

    /// Serves until the process stops.
    pub fn serve(self: &Arc<Self>, listener: UnixListener) {
        for stream in listener.incoming() {
            let stream = match stream {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("firstboot-helper: accept: {e}");
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            if self.connections.fetch_add(1, Ordering::SeqCst) >= self.cfg.max_connections {
                self.connections.fetch_sub(1, Ordering::SeqCst);
                send(&stream, &Response::busy("too many connections"));
                continue;
            }
            let me = Arc::clone(self);
            let spawned = std::thread::Builder::new()
                .name("conn".into())
                .spawn(move || {
                    me.handle(stream);
                    me.connections.fetch_sub(1, Ordering::SeqCst);
                });
            if spawned.is_err() {
                self.connections.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    pub fn handle(&self, stream: UnixStream) {
        let started = Instant::now();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
        let uid = peer_uid(&stream).ok();
        let who = uid.and_then(|u| self.identities().lookup(u));
        // The request is read before the caller is judged: closing a connection with unread input would cut the answer.
        let request = read_request(&stream);
        let argv: Vec<String> = request.as_ref().map(|r| r.argv.clone()).unwrap_or_default();
        let done = match (who, request) {
            (None, _) => Done::refused("this caller is not allowed to use the helper"),
            (Some(_), Err(why)) => Done::refused(why),
            (Some(who), Ok(req)) => self.process(who, &req),
        };
        let name = match (who, uid) {
            (Some(w), _) => w.name().to_string(),
            (None, Some(u)) => format!("uid:{u}"),
            (None, None) => "unknown".to_string(),
        };
        self.audit.write(&Record {
            who: &name,
            uid,
            argv: &argv,
            outcome: done.outcome,
            exit: done.exit,
            reason: done.reason.as_deref(),
            millis: started.elapsed().as_millis(),
        });
        send(&stream, &done.response);
    }

    fn acquire(&self, plan: &Plan) -> Result<Slot<'_>, String> {
        let mut s = self.slots.lock().unwrap_or_else(|e| e.into_inner());
        if s.running >= self.cfg.max_running {
            return Err(format!("{} commands are already running", s.running));
        }
        let group = plan.mutating.then_some(plan.group);
        if let Some(g) = group {
            if !s.groups.insert(g) {
                return Err(format!("another `{g}` change is already running"));
            }
        }
        s.running += 1;
        Ok(Slot {
            helper: self,
            group,
        })
    }

    fn process(&self, who: Identity, req: &Request) -> Done {
        let plan = match allow::check(who, &req.argv) {
            Ok(p) => p,
            Err(why) => return Done::refused(why),
        };
        let stdin = match (&req.stdin_b64, plan.stdin) {
            (None, _) => None,
            (Some(_), false) => return Done::refused("this command takes no input"),
            (Some(b), true) => match decode_stdin(b) {
                Ok(bytes) => Some(bytes),
                Err(why) => return Done::refused(why),
            },
        };
        let slot = match self.acquire(&plan) {
            Ok(s) => s,
            Err(why) => return Done::busy(&why),
        };
        let limits = Limits {
            timeout: if plan.long {
                self.cfg.long_timeout
            } else {
                self.cfg.timeout
            },
            max_stdout: self.cfg.max_stdout,
        };
        let ran = exec::run(
            &self.cfg.firstboot_bin,
            &self.cfg.cwd,
            &plan.args,
            stdin,
            &limits,
        );
        drop(slot);
        match ran {
            Err(e) => Done {
                response: Response {
                    exit: Some(127),
                    stderr: "the command could not be started".into(),
                    ..Response::default()
                },
                outcome: "error",
                exit: Some(127),
                reason: Some(format!("cannot start firstboot: {e}")),
            },
            Ok(o) => {
                let mut stdout = o.stdout;
                if o.truncated {
                    // keep whole lines only
                    let keep = stdout
                        .iter()
                        .rposition(|b| *b == b'\n')
                        .map_or(0, |i| i + 1);
                    stdout.truncate(keep);
                }
                let outcome = match (o.timed_out, o.exit) {
                    (true, _) => "timeout",
                    (false, 0) => "ok",
                    _ => "failed",
                };
                Done {
                    response: Response {
                        exit: Some(o.exit),
                        stdout: String::from_utf8_lossy(&stdout).into_owned(),
                        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
                        truncated: o.truncated,
                        timed_out: o.timed_out,
                        ..Response::default()
                    },
                    outcome,
                    exit: Some(o.exit),
                    reason: None,
                }
            }
        }
    }
}

/// Binds and serves with `cfg`.
pub fn run(cfg: Config) -> Result<()> {
    let helper = Helper::new(cfg);
    let listener = helper.bind()?;
    helper.serve(listener);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_group_id_is_read_from_the_group_file() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("group");
        std::fs::write(
            &f,
            "root:x:0:\nfirstboot-helper:x:990:firstboot-panel,firstboot-mcp\nfirstboot:x:abc:\n",
        )
        .unwrap();
        assert_eq!(gid_of(&f, "firstboot-helper"), Some(990));
        assert_eq!(gid_of(&f, "firstboot"), None);
        assert_eq!(gid_of(&f, "nope"), None);
    }

    #[test]
    fn standard_input_is_checked() {
        let b = |s: &[u8]| base64::engine::general_purpose::STANDARD.encode(s);
        assert_eq!(
            decode_stdin(&b(b"services: {}\n")).unwrap(),
            b"services: {}\n"
        );
        assert!(decode_stdin("!!!").is_err());
        assert!(decode_stdin(&b(b"a\0b")).is_err());
        assert!(decode_stdin(&b(&[0xff, 0xfe])).is_err());
        assert!(decode_stdin(&b(&vec![b'a'; MAX_STDIN + 1])).is_err());
        assert!(decode_stdin(&b(&vec![b'a'; MAX_STDIN])).is_ok());
    }
}
