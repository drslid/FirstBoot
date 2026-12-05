use std::io::IsTerminal;

/// The state tags of the "boot line", the signature of FirstBoot's output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tag {
    Ok,
    Run,
    Warn,
    Fail,
    Skip,
}

impl Tag {
    pub fn text(self) -> &'static str {
        match self {
            Tag::Ok => "[ OK ]",
            Tag::Run => "[ .. ]",
            Tag::Warn => "[WARN]",
            Tag::Fail => "[FAIL]",
            Tag::Skip => "[SKIP]",
        }
    }

    fn json(self) -> &'static str {
        match self {
            Tag::Ok => "ok",
            Tag::Run => "run",
            Tag::Warn => "warn",
            Tag::Fail => "fail",
            Tag::Skip => "skip",
        }
    }

    fn colour(self) -> &'static str {
        match self {
            Tag::Ok => "\x1b[38;2;79;227;161m",
            Tag::Run => "\x1b[38;2;92;200;240m",
            Tag::Warn => "\x1b[38;2;242;184;75m",
            Tag::Fail => "\x1b[38;2;255;107;107m",
            Tag::Skip => "\x1b[38;2;122;141;130m",
        }
    }
}

/// Terminal output. `plain` drops colour and glyphs, `json` prints one JSON object per line.
#[derive(Clone, Debug)]
pub struct Ui {
    pub colour: bool,
    pub json: bool,
    pub quiet: bool,
}

impl Ui {
    pub fn detect(plain: bool, json: bool, quiet: bool) -> Ui {
        let colour = !plain
            && !json
            && std::env::var_os("NO_COLOR").is_none()
            && std::io::stdout().is_terminal();
        Ui {
            colour,
            json,
            quiet,
        }
    }

    pub fn plain() -> Ui {
        Ui {
            colour: false,
            json: false,
            quiet: false,
        }
    }

    /// Renders one boot line: tag, message, evidence on the right.
    pub fn render(&self, tag: Tag, msg: &str, evidence: Option<&str>) -> String {
        if self.json {
            let ev = evidence
                .map(|e| format!(",\"evidence\":{}", json_str(e)))
                .unwrap_or_default();
            return format!(
                "{{\"tag\":\"{}\",\"message\":{}{}}}",
                tag.json(),
                json_str(msg),
                ev
            );
        }
        let tag_text = if self.colour {
            format!("{}{}\x1b[0m", tag.colour(), tag.text())
        } else {
            tag.text().to_string()
        };
        match evidence {
            Some(e) if !e.is_empty() => {
                let pad = 46usize.saturating_sub(msg.chars().count());
                let e = if self.colour {
                    format!("\x1b[38;2;143;163;152m{e}\x1b[0m")
                } else {
                    e.to_string()
                };
                format!("{tag_text} {msg}{}  {e}", " ".repeat(pad))
            }
            _ => format!("{tag_text} {msg}"),
        }
    }

    pub fn line(&self, tag: Tag, msg: &str, evidence: Option<&str>) {
        if self.quiet && matches!(tag, Tag::Ok | Tag::Run | Tag::Skip) {
            return;
        }
        println!("{}", self.render(tag, msg, evidence));
    }

    pub fn heading(&self, text: &str) {
        if self.json || self.quiet {
            return;
        }
        if self.colour {
            println!("\n\x1b[38;2;79;227;161m▍\x1b[0m {text}\n");
        } else {
            println!("\n> {text}\n");
        }
    }

    pub fn note(&self, text: &str) {
        if !self.json && !self.quiet {
            println!("{text}");
        }
    }
}

fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".into())
}
