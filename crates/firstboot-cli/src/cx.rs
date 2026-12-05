//! The context every command runs in: the core's [`Ctx`] (root directory, flags), the [`Sys`] that touches the
//! machine, and the output helpers (boot lines in the terminal, one JSON object per line with `--json`).

use std::collections::VecDeque;
use std::io::{BufRead, IsTerminal};

use anyhow::{Context as _, Result};
use firstboot_core::{exit, Ctx, Tag};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Map, Value};

use crate::sys::{Cmd, Out, Sys};

pub struct Cx {
    pub ctx: Ctx,
    pub sys: Box<dyn Sys>,
    pub yes: bool,
    /// Seconds since the epoch; tests set it.
    pub now: u64,
    /// Answers for prompts, consumed before standard input is read (tests, `run_json_with`).
    pub inputs: VecDeque<String>,
    /// When true and the root is not `/`, commands that change the system are skipped (like `Ctx::run`).
    pub skip_system_off_root: bool,
    /// Every record that was printed, as JSON, in order.
    pub records: Vec<Value>,
    /// Records are kept but nothing is printed (a bundle collects reports without showing them).
    pub silent: bool,
}

pub fn tag_name(t: Tag) -> &'static str {
    match t {
        Tag::Ok => "ok",
        Tag::Run => "run",
        Tag::Warn => "warn",
        Tag::Fail => "fail",
        Tag::Skip => "skip",
    }
}

impl Cx {
    pub fn new(ctx: Ctx, sys: Box<dyn Sys>) -> Cx {
        Cx {
            ctx,
            sys,
            yes: false,
            now: crate::util::now(),
            inputs: VecDeque::new(),
            skip_system_off_root: false,
            records: Vec::new(),
            silent: false,
        }
    }

    pub fn json(&self) -> bool {
        self.ctx.ui.json
    }

    pub fn path(&self, abs: &str) -> std::path::PathBuf {
        self.ctx.path(abs)
    }

    pub fn root_str(&self) -> String {
        self.ctx.root.to_string_lossy().into_owned()
    }

    /// Runs `f` without printing and returns the records it produced.
    pub fn capture(&mut self, f: impl FnOnce(&mut Cx) -> i32) -> (i32, Vec<Value>) {
        let (was, start) = (self.silent, self.records.len());
        self.silent = true;
        let code = f(self);
        self.silent = was;
        (code, self.records.split_off(start))
    }

    fn print_json(&mut self, v: Value) {
        if !self.silent {
            println!("{}", serde_json::to_string(&v).unwrap_or_default());
        }
        self.records.push(v);
    }

    /// One boot line, and in JSON mode one object: `{"tag","message","evidence"?, ...extra}`.
    pub fn emit(&mut self, tag: Tag, msg: &str, evidence: Option<&str>, extra: Value) {
        let mut obj = Map::new();
        obj.insert("tag".into(), tag_name(tag).into());
        obj.insert("message".into(), msg.into());
        if let Some(e) = evidence.filter(|e| !e.is_empty()) {
            obj.insert("evidence".into(), e.into());
        }
        if let Value::Object(m) = extra {
            obj.extend(m);
        }
        if self.json() {
            self.print_json(Value::Object(obj));
        } else {
            if !self.silent {
                self.ctx.ui.line(tag, msg, evidence);
            }
            self.records.push(Value::Object(obj));
        }
    }

    pub fn line(&mut self, tag: Tag, msg: &str, evidence: Option<&str>) {
        self.emit(tag, msg, evidence, Value::Null);
    }

    pub fn ok(&mut self, msg: &str, evidence: &str) {
        self.emit(Tag::Ok, msg, Some(evidence), Value::Null);
    }

    pub fn warn(&mut self, msg: &str, evidence: &str) {
        self.emit(Tag::Warn, msg, Some(evidence), Value::Null);
    }

    /// A failure line; returns exit code 1 so that `return cx.fail(..)` reads naturally.
    pub fn fail(&mut self, msg: &str, evidence: &str) -> i32 {
        self.emit(Tag::Fail, msg, Some(evidence), Value::Null);
        exit::FAILED
    }

    /// A refusal by a safety rule; returns exit code 4.
    pub fn refuse(&mut self, msg: &str, evidence: &str) -> i32 {
        self.emit(Tag::Fail, msg, Some(evidence), json!({"refused": true}));
        exit::REFUSED
    }

    /// Plain information; `{"tag":"info","message"}` in JSON mode, hidden by `-q`.
    pub fn info(&mut self, text: &str) {
        if self.json() {
            self.print_json(json!({"tag":"info","message":text}));
        } else {
            if !self.silent {
                self.ctx.ui.note(text);
            }
            self.records.push(json!({"tag":"info","message":text}));
        }
    }

    /// A record without a verdict (a log line, a table row). `untrusted` marks text that comes from outside.
    pub fn data(&mut self, kind: &str, text: &str, untrusted: bool, extra: Value) {
        let mut obj = Map::new();
        obj.insert("tag".into(), "data".into());
        obj.insert("kind".into(), kind.into());
        obj.insert("message".into(), text.into());
        if untrusted {
            obj.insert("untrusted".into(), true.into());
        }
        if let Value::Object(m) = extra {
            obj.extend(m);
        }
        if self.json() {
            self.print_json(Value::Object(obj));
        } else {
            if !self.silent {
                println!("{text}");
            }
            self.records.push(Value::Object(obj));
        }
    }

    /// The next useful command, printed last: `Next: firstboot app logs shop -f`.
    pub fn next(&mut self, command: &str) {
        if self.json() {
            self.print_json(json!({"tag":"info","kind":"next","message":command}));
        } else {
            if !self.ctx.ui.quiet && !self.silent {
                println!("\nNext: `{command}`");
            }
            self.records
                .push(json!({"tag":"info","kind":"next","message":command}));
        }
    }

    /// Runs a read-only command. None when the program is not installed.
    pub fn query(&self, cmd: Cmd) -> Option<Out> {
        self.sys.run(&cmd)
    }

    /// Runs a command that changes the system. In dry-run it only says what it would do.
    pub fn mutate(&mut self, cmd: Cmd) -> Option<Out> {
        if self.ctx.dry_run {
            let line = cmd.line();
            self.line(Tag::Skip, &format!("would run: {line}"), None);
            return Some(Out::default());
        }
        if self.skip_system_off_root && !self.ctx.live() {
            self.ctx.commands.push(cmd.line());
            return Some(Out::default());
        }
        self.ctx.commands.push(cmd.line());
        self.sys.run(&cmd)
    }

    /// Writes a file under the root (atomic, backed up once for `firstboot undo`). In dry-run says what it would write.
    pub fn write(&mut self, abs: &str, content: &str, mode: u32) -> Result<bool> {
        let changed = self.ctx.write_file(abs, content, mode)?;
        if self.ctx.dry_run && changed {
            self.line(Tag::Skip, &format!("would write {abs}"), None);
        }
        Ok(changed)
    }

    pub fn read_json<T: DeserializeOwned + Default>(&self, abs: &str) -> Result<T> {
        match self.ctx.read(abs)? {
            Some(text) if !text.trim().is_empty() => {
                serde_json::from_str(&text).with_context(|| format!("{abs} is not valid JSON"))
            }
            _ => Ok(T::default()),
        }
    }

    pub fn write_json<T: Serialize>(&mut self, abs: &str, value: &T, mode: u32) -> Result<bool> {
        let mut text = serde_json::to_string_pretty(value)?;
        text.push('\n');
        self.write(abs, &text, mode)
    }

    /// Like `write`, for a file in a folder that a service user can write: the owner (`user:group`) is set on the open
    /// file and a link planted at the target is replaced, never followed.
    pub fn write_owned(
        &mut self,
        abs: &str,
        content: &str,
        mode: u32,
        owner: &str,
    ) -> Result<bool> {
        let changed = self.ctx.write_file_owned(abs, content, mode, owner)?;
        if self.ctx.dry_run && changed {
            self.line(Tag::Skip, &format!("would write {abs}"), None);
        }
        Ok(changed)
    }

    pub fn exists(&self, abs: &str) -> bool {
        self.path(abs).exists()
    }

    pub fn lockdown_active(&self) -> bool {
        self.exists("/var/lib/firstboot/lockdown.json")
    }

    /// Asks before something that cannot be undone. `Err(code)` is the exit code to return: 3 when nobody can answer
    /// (no terminal, JSON mode) and `--yes` was not given, 0 when the user said no.
    pub fn confirm(&mut self, question: &str) -> Result<(), i32> {
        if self.yes || self.ctx.dry_run {
            return Ok(());
        }
        if let Some(a) = self.inputs.pop_front() {
            return if matches!(a.trim().to_lowercase().as_str(), "y" | "yes") {
                Ok(())
            } else {
                self.declined()
            };
        }
        if self.json() || !std::io::stdin().is_terminal() {
            self.emit(
                Tag::Warn,
                question,
                Some("add --yes to go on"),
                json!({"kind":"confirm"}),
            );
            return Err(exit::WAITING);
        }
        print!("{question} [y/N] ");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        let mut a = String::new();
        let _ = std::io::stdin().lock().read_line(&mut a);
        if matches!(a.trim().to_lowercase().as_str(), "y" | "yes") {
            Ok(())
        } else {
            self.declined()
        }
    }

    fn declined(&mut self) -> Result<(), i32> {
        self.line(Tag::Skip, "cancelled, nothing was changed", None);
        Err(exit::DONE)
    }

    /// Reads a secret without echo on a terminal, or one line from a pipe.
    pub fn read_secret(&mut self, prompt: &str) -> Option<String> {
        if let Some(a) = self.inputs.pop_front() {
            return Some(a);
        }
        let tty = std::io::stdin().is_terminal();
        if tty {
            eprint!("{prompt}: ");
            let _ = std::process::Command::new("stty").arg("-echo").status();
        }
        let mut line = String::new();
        let n = std::io::stdin().lock().read_line(&mut line).ok();
        if tty {
            let _ = std::process::Command::new("stty").arg("echo").status();
            eprintln!();
        }
        match n {
            Some(n) if n > 0 => Some(line.trim_end_matches(['\n', '\r']).to_string()),
            _ => None,
        }
    }

    /// Runs `f` and turns an error into a `[FAIL]` line with exit code 1.
    pub fn guard(&mut self, what: &str, f: impl FnOnce(&mut Cx) -> Result<i32>) -> i32 {
        match f(self) {
            Ok(code) => code,
            Err(e) => self.fail(what, &format!("{e:#}")),
        }
    }
}

/// `if let Err(code) = cx.confirm(..) { return code; }` in one word.
#[macro_export]
macro_rules! confirm {
    ($cx:expr, $q:expr) => {
        if let Err(code) = $cx.confirm($q) {
            return code;
        }
    };
}

/// Like `confirm!`, for functions that return `anyhow::Result<i32>`.
#[macro_export]
macro_rules! confirm_r {
    ($cx:expr, $q:expr) => {
        if let Err(code) = $cx.confirm($q) {
            return Ok(code);
        }
    };
}

#[cfg(test)]
pub mod testing {
    use super::*;
    use crate::sys::fake::FakeSys;
    use firstboot_core::Ui;

    /// A context on a temporary root with a fake system, JSON output, `--yes` off.
    pub fn cx_with(sys: FakeSys) -> (Cx, tempfile::TempDir, std::rc::Rc<FakeSys>) {
        let dir = tempfile::tempdir().unwrap();
        let mut ui = Ui::plain();
        ui.json = true;
        let sys = std::rc::Rc::new(sys);
        let mut cx = Cx::new(Ctx::new(dir.path(), ui), Box::new(sys.clone()));
        cx.now = 1_800_000_000;
        (cx, dir, sys)
    }

    pub fn tags(cx: &Cx) -> Vec<String> {
        cx.records
            .iter()
            .map(|r| {
                format!(
                    "{}:{}",
                    r["tag"].as_str().unwrap_or(""),
                    r["message"].as_str().unwrap_or("")
                )
            })
            .collect()
    }

    pub fn has(cx: &Cx, tag: &str, needle: &str) -> bool {
        cx.records
            .iter()
            .any(|r| r["tag"] == tag && r["message"].as_str().unwrap_or("").contains(needle))
    }
}
