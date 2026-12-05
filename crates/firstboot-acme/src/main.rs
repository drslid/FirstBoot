//! `firstboot-acme`: a small command for development and for the renewal timer.
//!
//!   firstboot-acme issue <name> [options]
//!   firstboot-acme renew [options]
//!
//! Options: --directory URL, --webroot DIR, --certs-dir DIR, --account-dir DIR, --ca-file FILE, --email ADDR

use std::path::PathBuf;
use std::process::{Command, ExitCode};

use firstboot_acme::{renew_all, renewal_check, Config};

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("firstboot-acme: {e:#}");
            ExitCode::from(1)
        }
    }
}

fn run() -> anyhow::Result<ExitCode> {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().unwrap_or_default();
    let mut cfg = Config::production(
        "/var/www/firstboot-acme".into(),
        "/etc/firstboot/certs".into(),
        "/var/lib/firstboot/acme".into(),
    );
    let mut name = None;
    while let Some(a) = args.next() {
        let mut value = |what: &str| {
            args.next()
                .ok_or_else(|| anyhow::anyhow!("{what} needs a value"))
        };
        match a.as_str() {
            "--directory" => cfg.directory_url = value("--directory")?,
            "--webroot" => cfg.webroot = PathBuf::from(value("--webroot")?),
            "--certs-dir" => cfg.certs_dir = PathBuf::from(value("--certs-dir")?),
            "--account-dir" => cfg.account_dir = PathBuf::from(value("--account-dir")?),
            "--ca-file" => cfg.ca_file = Some(PathBuf::from(value("--ca-file")?)),
            "--email" => cfg.contact = Some(value("--email")?),
            n if !n.starts_with('-') && name.is_none() => name = Some(n.to_string()),
            other => anyhow::bail!("unknown option {other}"),
        }
    }
    match cmd.as_str() {
        "issue" => {
            let name = name.ok_or_else(|| anyhow::anyhow!("issue needs a name"))?;
            let i = firstboot_acme::issue(&cfg, &name)?;
            println!(
                "issued {name}: valid until {} (unix time), written to {}{}",
                i.info.not_after,
                i.fullchain.display(),
                if i.replaced {
                    ", as a renewal of the previous certificate (ARI)"
                } else {
                    ""
                }
            );
            Ok(ExitCode::SUCCESS)
        }
        "check" => {
            let name = name.ok_or_else(|| anyhow::anyhow!("check needs a name"))?;
            let r = renewal_check(&cfg, &name, firstboot_acme::now())?;
            println!(
                "{name}: {} ({})",
                if r.due.is_due() { "due" } else { "not due" },
                r.due.reason()
            );
            Ok(ExitCode::SUCCESS)
        }
        "renew" => {
            let mut failed = false;
            let report = renew_all(&cfg, &mut || {
                let t = Command::new("nginx").arg("-t").output()?;
                anyhow::ensure!(
                    t.status.success(),
                    "nginx -t failed: {}",
                    String::from_utf8_lossy(&t.stderr).trim()
                );
                let r = Command::new("systemctl")
                    .args(["reload", "nginx"])
                    .status()?;
                anyhow::ensure!(r.success(), "systemctl reload nginx failed");
                Ok(())
            });
            for (name, outcome) in report {
                use firstboot_acme::Outcome::*;
                match outcome {
                    Fresh(why) => println!("{name}: not due ({why})"),
                    Renewed(i) => println!(
                        "{name}: renewed, valid until {} (unix time)",
                        i.info.not_after
                    ),
                    Failed(why) => {
                        failed = true;
                        eprintln!("{name}: FAILED: {why}");
                    }
                }
            }
            Ok(if failed {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            })
        }
        _ => {
            eprintln!("usage: firstboot-acme issue <name> | check <name> | renew  [--directory URL --webroot DIR --certs-dir DIR --account-dir DIR --ca-file FILE --email ADDR]");
            Ok(ExitCode::from(2))
        }
    }
}
