//! `firstboot cert`: certificates issued by FirstBoot's own ACME client (the renewal timer calls `cert renew`).

use clap::{Args, Subcommand};
use firstboot_core::{exit, Tag};
use serde_json::json;

use crate::cx::Cx;

#[derive(Args, Debug)]
#[command(
    about = "Certificates: list and renew",
    long_about = "FirstBoot gets and renews its HTTPS certificates itself (Let's Encrypt, HTTP-01 through port 80, renewal that follows ARI).\nA timer runs `firstboot cert renew` every day; it only renews what is due.",
    after_long_help = "Examples:\n  firstboot cert list\n  firstboot cert renew"
)]
pub struct Opts {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Show each certificate and when it expires
    List,
    /// Renew the certificates that are due, then reload nginx
    Renew,
}

fn config(cx: &Cx) -> firstboot_acme::Config {
    firstboot_acme::Config::production(
        cx.ctx.path("/var/www/firstboot-acme"),
        cx.ctx.path("/etc/firstboot/certs"),
        cx.ctx.path("/var/lib/firstboot/acme"),
    )
}

pub fn run(o: Opts, cx: &mut Cx) -> i32 {
    match o.cmd {
        Cmd::List => list(cx),
        Cmd::Renew => renew(cx),
    }
}

fn list(cx: &mut Cx) -> i32 {
    let cfg = config(cx);
    let Ok(rd) = std::fs::read_dir(&cfg.certs_dir) else {
        cx.emit(
            Tag::Warn,
            "no certificate yet",
            Some("run: firstboot domain add"),
            json!({"kind":"cert_none"}),
        );
        return exit::FAILED;
    };
    let mut names: Vec<String> = rd
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    for name in names {
        match firstboot_acme::cert::read_info(&cfg.cert_dir(&name).join("fullchain.pem")) {
            Ok(info) => {
                let days = (info.not_after - firstboot_acme::now()) / 86_400;
                cx.emit(
                    Tag::Ok,
                    &name,
                    Some(&format!("{days} days left")),
                    json!({"kind":"cert","name":name,"not_after":info.not_after,"days_left":days}),
                );
            }
            Err(e) => cx.emit(
                Tag::Warn,
                &name,
                Some(&format!("{e:#}")),
                json!({"kind":"cert","name":name}),
            ),
        }
    }
    exit::DONE
}

fn renew(cx: &mut Cx) -> i32 {
    if cx.ctx.dry_run {
        cx.emit(
            Tag::Skip,
            "certificate renewal",
            Some("dry run"),
            json!({"kind":"cert_renew"}),
        );
        return exit::DONE;
    }
    firstboot_acme::init_tls();
    let cfg = config(cx);
    let live = cx.ctx.live();
    let report = firstboot_acme::renew_all(&cfg, &mut || {
        if !live {
            return Ok(());
        }
        let t = std::process::Command::new("nginx").arg("-t").output()?;
        anyhow::ensure!(
            t.status.success(),
            "nginx -t failed: {}",
            String::from_utf8_lossy(&t.stderr).trim()
        );
        let r = std::process::Command::new("systemctl")
            .args(["reload", "nginx"])
            .status()?;
        anyhow::ensure!(r.success(), "systemctl reload nginx failed");
        Ok(())
    });
    let mut code = exit::DONE;
    for (name, outcome) in report {
        match outcome {
            firstboot_acme::Outcome::Fresh(why) => cx.emit(Tag::Ok, &name, Some(&format!("not due ({why})")), json!({"kind":"cert_renew","name":name,"renewed":false})),
            firstboot_acme::Outcome::Renewed(i) => cx.emit(Tag::Ok, &name, Some("renewed"), json!({"kind":"cert_renew","name":name,"renewed":true,"not_after":i.info.not_after})),
            firstboot_acme::Outcome::Failed(why) => {
                code = exit::FAILED;
                cx.emit(Tag::Fail, &name, Some(&why), json!({"kind":"cert_renew","name":name,"renewed":false}));
            }
        }
    }
    code
}
