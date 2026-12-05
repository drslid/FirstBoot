//! A fake [`Sys`] for tests: canned answers by command prefix, a record of every call.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::IpAddr;

use super::{Cmd, Out, Sys};

#[derive(Default)]
pub struct FakeSys {
    rules: RefCell<Vec<(String, Out)>>,
    missing: RefCell<Vec<String>>,
    http: RefCell<Vec<(String, u16, String)>>,
    dns: RefCell<HashMap<String, Vec<IpAddr>>>,
    pub calls: RefCell<Vec<String>>,
    pub stdins: RefCell<Vec<(String, String)>>,
    /// Streams answer with these lines first.
    pub stream_lines: RefCell<Vec<String>>,
}

impl FakeSys {
    pub fn new() -> FakeSys {
        FakeSys::default()
    }

    /// Answer commands whose line starts with `prefix` (the first matching rule wins).
    pub fn on(self, prefix: &str, out: Out) -> FakeSys {
        self.rules.borrow_mut().push((prefix.into(), out));
        self
    }

    pub fn missing(self, prog: &str) -> FakeSys {
        self.missing.borrow_mut().push(prog.into());
        self
    }

    /// Answer `METHOD path` with a status and a body.
    pub fn on_http(self, req: &str, status: u16, body: &str) -> FakeSys {
        self.http
            .borrow_mut()
            .push((req.into(), status, body.into()));
        self
    }

    pub fn dns(self, name: &str, ips: &[&str]) -> FakeSys {
        self.dns.borrow_mut().insert(
            name.into(),
            ips.iter().filter_map(|i| i.parse().ok()).collect(),
        );
        self
    }

    pub fn called(&self, prefix: &str) -> bool {
        self.calls.borrow().iter().any(|c| c.starts_with(prefix))
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls.borrow().clone()
    }

    fn answer(&self, cmd: &Cmd) -> Option<Out> {
        let line = cmd.line();
        self.calls.borrow_mut().push(line.clone());
        if let Some(s) = &cmd.stdin {
            self.stdins.borrow_mut().push((line.clone(), s.clone()));
        }
        if self.missing.borrow().iter().any(|m| m == &cmd.prog) {
            return None;
        }
        let rules = self.rules.borrow();
        Some(
            rules
                .iter()
                .find(|(p, _)| line.starts_with(p.as_str()))
                .map(|(_, o)| o.clone())
                .unwrap_or_default(),
        )
    }
}

impl Sys for FakeSys {
    fn run(&self, cmd: &Cmd) -> Option<Out> {
        self.answer(cmd)
    }

    fn stream(&self, cmd: &Cmd, on_line: &mut dyn FnMut(&str) -> bool) -> Option<i32> {
        let out = self.answer(cmd)?;
        let lines: Vec<String> = self
            .stream_lines
            .borrow()
            .iter()
            .cloned()
            .chain(out.stdout.lines().map(String::from))
            .collect();
        for l in lines {
            if !on_line(&l) {
                break;
            }
        }
        Some(out.status)
    }

    fn interactive(&self, cmd: &Cmd) -> Option<i32> {
        self.answer(cmd).map(|o| o.status)
    }

    fn http(
        &self,
        method: &str,
        addr: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, String), String> {
        self.calls.borrow_mut().push(
            format!("HTTP {method} {addr}{path} {}", body.unwrap_or(""))
                .trim_end()
                .to_string(),
        );
        let key = format!("{method} {path}");
        self.http
            .borrow()
            .iter()
            .find(|(r, _, _)| key.starts_with(r.as_str()))
            .map(|(_, s, b)| (*s, b.clone()))
            .ok_or_else(|| "connection refused".to_string())
    }

    fn resolve(&self, name: &str) -> Vec<IpAddr> {
        self.dns.borrow().get(name).cloned().unwrap_or_default()
    }

    fn which(&self, prog: &str) -> bool {
        !self.missing.borrow().iter().any(|m| m == prog)
    }
}

/// Lets a test keep a handle on the fake while the context owns a box.
impl Sys for std::rc::Rc<FakeSys> {
    fn run(&self, cmd: &Cmd) -> Option<Out> {
        (**self).run(cmd)
    }
    fn stream(&self, cmd: &Cmd, on_line: &mut dyn FnMut(&str) -> bool) -> Option<i32> {
        (**self).stream(cmd, on_line)
    }
    fn interactive(&self, cmd: &Cmd) -> Option<i32> {
        (**self).interactive(cmd)
    }
    fn http(
        &self,
        method: &str,
        addr: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<(u16, String), String> {
        (**self).http(method, addr, path, body)
    }
    fn resolve(&self, name: &str) -> Vec<IpAddr> {
        (**self).resolve(name)
    }
    fn which(&self, prog: &str) -> bool {
        (**self).which(prog)
    }
}
