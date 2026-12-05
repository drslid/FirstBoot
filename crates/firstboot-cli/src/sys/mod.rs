//! Every interaction with the machine goes through the [`Sys`] trait, so that tests can fake it.
//! The parsers of what the tools print live in the sibling modules and are pure functions.

pub mod blocky;
pub mod cscli;
pub mod docker;
pub mod fake;
pub mod nft;
pub mod proc;
pub mod restic;
pub mod ss;
pub mod wg;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

/// A command to run: program, arguments, optional standard input (for secrets: never on the command line), environment.
#[derive(Clone, Debug, Default)]
pub struct Cmd {
    pub prog: String,
    pub args: Vec<String>,
    pub stdin: Option<String>,
    pub env: Vec<(String, String)>,
    pub cwd: Option<PathBuf>,
}

impl Cmd {
    pub fn new(prog: &str) -> Cmd {
        Cmd {
            prog: prog.into(),
            ..Cmd::default()
        }
    }

    pub fn args<I, S>(mut self, args: I) -> Cmd
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.args
            .extend(args.into_iter().map(|a| a.as_ref().to_string()));
        self
    }

    pub fn arg(mut self, a: &str) -> Cmd {
        self.args.push(a.into());
        self
    }

    pub fn stdin(mut self, text: impl Into<String>) -> Cmd {
        self.stdin = Some(text.into());
        self
    }

    pub fn env(mut self, k: &str, v: &str) -> Cmd {
        self.env.push((k.into(), v.into()));
        self
    }

    pub fn envs(mut self, vars: &[(String, String)]) -> Cmd {
        self.env.extend(vars.iter().cloned());
        self
    }

    pub fn cwd(mut self, dir: impl Into<PathBuf>) -> Cmd {
        self.cwd = Some(dir.into());
        self
    }

    /// `prog arg arg`, for logs and for the fake. Never contains the standard input or the environment.
    pub fn line(&self) -> String {
        std::iter::once(self.prog.as_str())
            .chain(self.args.iter().map(|a| a.as_str()))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

#[derive(Clone, Debug, Default)]
pub struct Out {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Out {
    pub fn ok(&self) -> bool {
        self.status == 0
    }

    pub fn with(status: i32, stdout: &str, stderr: &str) -> Out {
        Out {
            status,
            stdout: stdout.into(),
            stderr: stderr.into(),
        }
    }

    pub fn good(stdout: &str) -> Out {
        Out::with(0, stdout, "")
    }

    /// The last non-empty line of stderr, or of stdout, for an error message.
    pub fn reason(&self) -> String {
        let pick = |s: &str| {
            s.lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .map(|l| l.trim().to_string())
        };
        pick(&self.stderr)
            .or_else(|| pick(&self.stdout))
            .unwrap_or_else(|| format!("exit status {}", self.status))
    }
}

pub trait Sys {
    /// Runs a command and waits. None when the program is not installed.
    fn run(&self, cmd: &Cmd) -> Option<Out>;
    /// Runs a command and hands each output line (stdout and stderr together) to `on_line` until it returns false or the command ends.
    fn stream(&self, cmd: &Cmd, on_line: &mut dyn FnMut(&str) -> bool) -> Option<i32>;
    /// Runs a command attached to the terminal (a shell in a container).
    fn interactive(&self, cmd: &Cmd) -> Option<i32>;
    /// A small HTTP request to `host:port`. Returns the status and the body.
    fn http(
        &self,
        method: &str,
        addr: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, String), String>;
    /// Addresses of a name, through the system resolver.
    fn resolve(&self, name: &str) -> Vec<IpAddr>;
    /// True when the program is in `PATH`.
    fn which(&self, prog: &str) -> bool;
}

pub struct RealSys;

fn build(cmd: &Cmd) -> Command {
    let mut c = Command::new(&cmd.prog);
    c.args(&cmd.args);
    for (k, v) in &cmd.env {
        c.env(k, v);
    }
    if let Some(d) = &cmd.cwd {
        c.current_dir(d);
    }
    c
}

impl Sys for RealSys {
    fn run(&self, cmd: &Cmd) -> Option<Out> {
        let mut c = build(cmd);
        c.stdout(Stdio::piped()).stderr(Stdio::piped());
        c.stdin(if cmd.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        let mut child = match c.spawn() {
            Ok(ch) => ch,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => return Some(Out::with(126, "", &e.to_string())),
        };
        if let (Some(text), Some(mut pipe)) = (&cmd.stdin, child.stdin.take()) {
            let _ = pipe.write_all(text.as_bytes());
        }
        let out = child.wait_with_output().ok()?;
        Some(Out {
            status: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    fn stream(&self, cmd: &Cmd, on_line: &mut dyn FnMut(&str) -> bool) -> Option<i32> {
        if !self.which(&cmd.prog) {
            return None;
        }
        // stderr is merged into stdout by the shell so that the order of lines is kept
        let mut c = Command::new("sh");
        c.arg("-c")
            .arg("exec \"$0\" \"$@\" 2>&1")
            .arg(&cmd.prog)
            .args(&cmd.args);
        for (k, v) in &cmd.env {
            c.env(k, v);
        }
        c.stdout(Stdio::piped()).stdin(Stdio::null());
        let mut child = c.spawn().ok()?;
        let stdout = child.stdout.take()?;
        for line in BufReader::new(stdout).split(b'\n') {
            let Ok(bytes) = line else { break };
            if !on_line(&String::from_utf8_lossy(&bytes)) {
                let _ = child.kill();
                break;
            }
        }
        Some(child.wait().ok().and_then(|s| s.code()).unwrap_or(-1))
    }

    fn interactive(&self, cmd: &Cmd) -> Option<i32> {
        match build(cmd).status() {
            Ok(s) => Some(s.code().unwrap_or(-1)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => Some(126),
        }
    }

    fn http(
        &self,
        method: &str,
        addr: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, String), String> {
        let sock = addr
            .to_socket_addrs()
            .map_err(|e| e.to_string())?
            .next()
            .ok_or("no address")?;
        let mut s =
            TcpStream::connect_timeout(&sock, Duration::from_secs(5)).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(15))).ok();
        s.set_write_timeout(Some(Duration::from_secs(5))).ok();
        let body = body.unwrap_or("");
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
        let mut raw = Vec::new();
        s.take(2 * 1024 * 1024)
            .read_to_end(&mut raw)
            .map_err(|e| e.to_string())?;
        parse_http_response(&raw)
    }

    fn resolve(&self, name: &str) -> Vec<IpAddr> {
        (name, 80)
            .to_socket_addrs()
            .map(|it| it.map(|s| s.ip()).collect())
            .unwrap_or_default()
    }

    fn which(&self, prog: &str) -> bool {
        firstboot_core::sys::which(prog).is_some()
            || ["/usr/sbin", "/sbin", "/usr/local/sbin"]
                .iter()
                .any(|d| std::path::Path::new(d).join(prog).is_file())
    }
}

/// Splits an HTTP/1.x response into status and body; understands `Transfer-Encoding: chunked`.
pub fn parse_http_response(raw: &[u8]) -> Result<(u16, String), String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("incomplete answer")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = &raw[split + 4..];
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or("no status")?;
    let chunked = head.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:")
            && l.to_ascii_lowercase().contains("chunked")
    });
    let body = if chunked {
        dechunk(body)
    } else {
        body.to_vec()
    };
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

fn dechunk(mut b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(eol) = b.windows(2).position(|w| w == b"\r\n") {
        let size = usize::from_str_radix(
            String::from_utf8_lossy(&b[..eol])
                .split(';')
                .next()
                .unwrap_or("")
                .trim(),
            16,
        )
        .unwrap_or(0);
        b = &b[eol + 2..];
        if size == 0 || b.len() < size {
            if size != 0 {
                out.extend_from_slice(b);
            }
            break;
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size..];
        b = b.strip_prefix(b"\r\n").unwrap_or(b);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_plain_and_chunked() {
        let (c, b) =
            parse_http_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi").unwrap();
        assert_eq!((c, b.as_str()), (200, "hi"));
        let (c, b) = parse_http_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwiki\r\n3\r\npe!\r\n0\r\n\r\n").unwrap();
        assert_eq!((c, b.as_str()), (200, "wikipe!"));
        assert!(parse_http_response(b"garbage").is_err());
    }

    #[test]
    fn real_sys_reports_a_missing_program() {
        assert!(RealSys
            .run(&Cmd::new("firstboot-no-such-program"))
            .is_none());
        let o = RealSys
            .run(
                &Cmd::new("sh")
                    .args(["-c", "cat; echo err >&2; exit 3"])
                    .stdin("in"),
            )
            .unwrap();
        assert_eq!(
            (o.status, o.stdout.as_str(), o.stderr.trim()),
            (3, "in", "err")
        );
        assert_eq!(o.reason(), "err");
    }
}
