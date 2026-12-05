//! `firstboot help <topic>`, `firstboot completions <shell>` and `firstboot man`.

use std::io::Write;
use std::path::PathBuf;

use clap::{Args, ValueEnum};
use clap_complete::Shell;
use firstboot_core::{exit, Tag};
use serde_json::json;

use crate::cx::Cx;
use crate::topics;

#[derive(Args, Debug)]
#[command(
    about = "Guides in plain words",
    long_about = "`firstboot help` lists the guides; `firstboot help deploy` shows one. For the arguments of a command use `firstboot <command> --help`.",
    after_long_help = "Examples:\n  firstboot help\n  firstboot help deploy\n  firstboot help vpn"
)]
pub struct HelpOpts {
    /// deploy, domains, vpn, backup, mcp or lockdown
    topic: Option<String>,
}

#[derive(Args, Debug)]
#[command(
    about = "Shell completions (bash, zsh, fish, ...)",
    long_about = "Prints a completion script for your shell on standard output.",
    after_long_help = "Examples:\n  firstboot completions bash | sudo tee /etc/bash_completion.d/firstboot\n  firstboot completions zsh > ~/.zfunc/_firstboot\n  firstboot completions fish > ~/.config/fish/completions/firstboot.fish"
)]
pub struct CompletionsOpts {
    #[arg(value_enum)]
    shell: ShellArg,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ShellArg {
    Bash,
    Zsh,
    Fish,
    Elvish,
    Powershell,
}

impl From<ShellArg> for Shell {
    fn from(s: ShellArg) -> Shell {
        match s {
            ShellArg::Bash => Shell::Bash,
            ShellArg::Zsh => Shell::Zsh,
            ShellArg::Fish => Shell::Fish,
            ShellArg::Elvish => Shell::Elvish,
            ShellArg::Powershell => Shell::PowerShell,
        }
    }
}

#[derive(Args, Debug)]
#[command(
    about = "Manual pages, generated from the same definitions",
    long_about = "Prints the manual page of `firstboot` (roff) on standard output, or with --out-dir writes one page per command.",
    after_long_help = "Examples:\n  firstboot man | man -l -\n  firstboot man --out-dir /usr/local/share/man/man1"
)]
pub struct ManOpts {
    /// Write firstboot.1 and one page per command here
    #[arg(long, value_name = "DIR")]
    out_dir: Option<PathBuf>,
}

pub fn help(o: HelpOpts, cx: &mut Cx) -> i32 {
    let Some(t) = o.topic else {
        cx.info("Guides (firstboot help <topic>):");
        for (name, about) in topics::TOPICS {
            cx.emit(
                Tag::Ok,
                name,
                Some(about),
                json!({"kind":"topic","topic":name,"about":about}),
            );
        }
        cx.info("For the arguments of a command: firstboot <command> --help");
        return exit::DONE;
    };
    match topics::text(&t) {
        Some(text) => {
            if cx.json() {
                cx.emit(
                    Tag::Ok,
                    &t,
                    None,
                    json!({"kind":"guide","topic":t,"text":text}),
                );
            } else {
                println!("{text}");
            }
            exit::DONE
        }
        None => {
            let hint = topics::suggest(&t)
                .map(|s| format!("did you mean `firstboot help {s}`?"))
                .unwrap_or_else(|| {
                    format!(
                        "topics: {}",
                        topics::TOPICS
                            .iter()
                            .map(|(n, _)| *n)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                });
            cx.emit(
                Tag::Fail,
                &format!("there is no guide named `{t}`"),
                Some(&hint),
                json!({"usage":true}),
            );
            exit::USAGE
        }
    }
}

pub fn completions(o: CompletionsOpts) -> i32 {
    let mut cmd = crate::cli::command();
    // written in one go: `firstboot completions bash | head` must not panic on a closed pipe
    let mut buf = Vec::new();
    clap_complete::generate(Shell::from(o.shell), &mut cmd, "firstboot", &mut buf);
    let _ = std::io::stdout().write_all(&buf);
    exit::DONE
}

pub fn man(o: ManOpts, cx: &mut Cx) -> i32 {
    let cmd = crate::cli::command();
    match o.out_dir {
        None => {
            let mut buf = Vec::new();
            if let Err(e) = clap_mangen::Man::new(cmd).render(&mut buf) {
                return cx.fail("cannot render the manual page", &e.to_string());
            }
            let _ = std::io::stdout().write_all(&buf);
            exit::DONE
        }
        Some(dir) => {
            if let Err(e) = std::fs::create_dir_all(&dir) {
                return cx.fail(&format!("cannot create {}", dir.display()), &e.to_string());
            }
            let mut n = 0;
            if let Err(e) = write_pages(&cmd, "firstboot", &dir, &mut n) {
                return cx.fail("cannot write the manual pages", &e.to_string());
            }
            cx.ok(
                &format!("{n} manual pages written"),
                &dir.display().to_string(),
            );
            exit::DONE
        }
    }
}

fn write_pages(
    cmd: &clap::Command,
    name: &str,
    dir: &std::path::Path,
    n: &mut usize,
) -> std::io::Result<()> {
    let mut buf = Vec::new();
    clap_mangen::Man::new(cmd.clone().name(name.to_string())).render(&mut buf)?;
    std::fs::write(dir.join(format!("{name}.1")), buf)?;
    *n += 1;
    for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
        write_pages(sub, &format!("{name}-{}", sub.get_name()), dir, n)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;

    #[test]
    fn topics_and_typos() {
        let (mut cx, _d, _s) = cx_with(FakeSys::new());
        assert_eq!(help(HelpOpts { topic: None }, &mut cx), 0);
        assert_eq!(
            cx.records.iter().filter(|r| r["kind"] == "topic").count(),
            6
        );
        assert_eq!(
            help(
                HelpOpts {
                    topic: Some("vpn".into())
                },
                &mut cx
            ),
            0
        );
        assert!(cx.records.last().unwrap()["text"]
            .as_str()
            .unwrap()
            .contains("firstboot vpn add"));
        assert_eq!(
            help(
                HelpOpts {
                    topic: Some("depoy".into())
                },
                &mut cx
            ),
            2
        );
        assert!(cx.records.last().unwrap()["evidence"]
            .as_str()
            .unwrap()
            .contains("help deploy"));
    }

    #[test]
    fn man_pages_are_written_for_every_command() {
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        assert_eq!(
            man(
                ManOpts {
                    out_dir: Some(d.path().join("man"))
                },
                &mut cx
            ),
            0
        );
        let main = std::fs::read_to_string(d.path().join("man/firstboot.1")).unwrap();
        assert!(main.contains("firstboot"));
        assert!(
            d.path().join("man/firstboot-vpn.1").exists()
                && d.path().join("man/firstboot-vpn-add.1").exists()
        );
    }
}
