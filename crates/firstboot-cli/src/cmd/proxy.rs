//! The proxy files FirstBoot writes for apps (`/etc/nginx/conf.d/firstboot-apps/<app>.conf`) and their certificates.

use anyhow::Result;

use crate::cx::Cx;
use crate::sys::Cmd;

pub const VHOST_DIR: &str = "/etc/nginx/conf.d/firstboot-apps";
/// Where FirstBoot's ACME client keeps `<name>/fullchain.pem` and `privkey.pem` (steps 12 and 13 use the same).
pub const CERT_DIR: &str = firstboot_steps::proxy_api::CERTS_DIR;

pub fn vhost_path(app: &str) -> String {
    format!("{VHOST_DIR}/{app}.conf")
}

pub fn has_cert(cx: &Cx, domain: &str) -> bool {
    crate::util::valid_domain(domain)
        && cx.exists(&format!("{CERT_DIR}/{domain}/fullchain.pem"))
        && cx.exists(&format!("{CERT_DIR}/{domain}/privkey.pem"))
}

#[derive(Debug, PartialEq, Eq)]
pub enum Applied {
    /// nginx is not installed: the file is written but nothing serves it.
    NoNginx,
    /// The file is live; true when every name has its certificate.
    Live { all_certs: bool },
    /// nginx refused the file; it was put back.
    Refused(String),
    /// The file is valid but the main nginx configuration does not include the apps folder, so nothing serves it.
    NotIncluded,
}

/// One site per name, each with its own certificate: the full HTTPS site when the certificate exists, otherwise a site
/// that only answers the ACME challenge until it does.
fn render(cx: &Cx, app: &str, domains: &[String], upstream: &str) -> Result<String> {
    let mut text = format!(
        "# Managed by FirstBoot for the app {app}. Changes are overwritten: use `firstboot domain attach`.\n\n"
    );
    for d in domains {
        let one = [d.clone()];
        let site = if has_cert(cx, d) {
            firstboot_steps::proxy_api::app_site_conf(
                &cx.ctx,
                &firstboot_steps::proxy_api::AppSite {
                    names: &one,
                    upstream,
                    vpn_only: false,
                },
            )?
        } else {
            firstboot_steps::proxy_api::acme_only_conf(&one)?
        };
        text.push_str(&site);
        text.push('\n');
    }
    Ok(text)
}

/// Writes the sites for an app's names and reloads nginx after `nginx -t`, then asks for the certificates that are
/// missing (HTTP-01 through port 80, by FirstBoot's own ACME client) and switches those names to HTTPS.
pub fn attach(cx: &mut Cx, app: &str, domains: &[String], upstream: &str) -> Result<Applied> {
    if let Some(bad) = domains.iter().find(|d| !crate::util::valid_domain(d)) {
        anyhow::bail!("`{bad}` is not a domain name");
    }
    let path = vhost_path(app);
    let text = render(cx, app, domains, upstream)?;
    cx.write(&path, &text, 0o644)?;
    if cx.ctx.dry_run {
        return Ok(Applied::Live {
            all_certs: domains.iter().all(|d| has_cert(cx, d)),
        });
    }
    if !cx.sys.which("nginx") {
        return Ok(Applied::NoNginx);
    }
    if let Some(o) = cx.mutate(Cmd::new("nginx").arg("-t")) {
        if !o.ok() {
            let _ = cx.ctx.restore_file(&path);
            return Ok(Applied::Refused(o.reason()));
        }
    }
    reload(cx);
    // `nginx -T` lists every file it loaded: the proxy step must include the apps folder
    if let Some(o) = cx.query(Cmd::new("nginx").arg("-T")) {
        let all = format!("{}{}", o.stdout, o.stderr);
        if o.ok() && !all.trim().is_empty() && !all.contains(&path) {
            return Ok(Applied::NotIncluded);
        }
    }

    let missing: Vec<String> = domains
        .iter()
        .filter(|d| !has_cert(cx, d))
        .cloned()
        .collect();
    if !missing.is_empty() && cx.ctx.live() {
        issue_missing(cx, &missing);
        if domains.iter().any(|d| has_cert(cx, d)) {
            // at least one name now has a certificate: write its HTTPS site
            let full = render(cx, app, domains, upstream)?;
            cx.write(&path, &full, 0o644)?;
            if cx
                .mutate(Cmd::new("nginx").arg("-t"))
                .is_some_and(|o| !o.ok())
            {
                let _ = cx.ctx.restore_file(&path);
                cx.line(
                    firstboot_core::Tag::Warn,
                    "the HTTPS site was refused by nginx and put back",
                    None,
                );
            } else {
                reload(cx);
            }
        }
    }
    Ok(Applied::Live {
        all_certs: domains.iter().all(|d| has_cert(cx, d)),
    })
}

fn issue_missing(cx: &mut Cx, names: &[String]) {
    firstboot_acme::init_tls();
    let cfg = firstboot_steps::proxy_api::acme_config(&cx.ctx);
    for name in names {
        match firstboot_acme::issue(&cfg, name) {
            Ok(i) => cx.line(
                firstboot_core::Tag::Ok,
                &format!("certificate for {name}"),
                Some(&format!("valid until {} (unix time)", i.info.not_after)),
            ),
            Err(e) => cx.line(
                firstboot_core::Tag::Warn,
                &format!("no certificate for {name} yet"),
                Some(&format!(
                    "{e:#}. Check that the name points to this server (firstboot domain check {name}) and that port 80 is open"
                )),
            ),
        }
    }
}

pub fn detach(cx: &mut Cx, app: &str) -> Result<bool> {
    let p = cx.path(&vhost_path(app));
    if !p.exists() {
        return Ok(false);
    }
    if cx.ctx.dry_run {
        cx.line(
            firstboot_core::Tag::Skip,
            &format!("would remove {}", vhost_path(app)),
            None,
        );
        return Ok(true);
    }
    std::fs::remove_file(&p)?;
    if cx.sys.which("nginx")
        && cx
            .mutate(Cmd::new("nginx").arg("-t"))
            .is_some_and(|o| o.ok())
    {
        reload(cx);
    }
    Ok(true)
}

fn reload(cx: &mut Cx) {
    if cx
        .mutate(Cmd::new("systemctl").args(["reload", "nginx"]))
        .is_some_and(|o| o.ok())
    {
        return;
    }
    cx.mutate(Cmd::new("nginx").args(["-s", "reload"]));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cx::testing::*;
    use crate::sys::fake::FakeSys;
    use crate::sys::Out;

    #[test]
    fn nginx_that_does_not_load_the_folder_is_noticed() {
        let (mut cx, _d, _s) = cx_with(FakeSys::new().on(
            "nginx -T",
            Out::good("# configuration file /etc/nginx/nginx.conf:\n"),
        ));
        assert_eq!(
            attach(
                &mut cx,
                "shop",
                &["shop.example.com".into()],
                "127.0.0.1:18001"
            )
            .unwrap(),
            Applied::NotIncluded
        );
        let (mut cx, _d, _s) = cx_with(FakeSys::new().on(
            "nginx -T",
            Out::good("# configuration file /etc/nginx/conf.d/firstboot-apps/shop.conf:\n"),
        ));
        assert_eq!(
            attach(
                &mut cx,
                "shop",
                &["shop.example.com".into()],
                "127.0.0.1:18001"
            )
            .unwrap(),
            Applied::Live { all_certs: false }
        );
    }

    #[test]
    fn a_name_without_a_certificate_gets_port_80_and_a_request() {
        let (mut cx, d, s) = cx_with(FakeSys::new());
        let r = attach(
            &mut cx,
            "shop",
            &["shop.example.com".into()],
            "127.0.0.1:18001",
        )
        .unwrap();
        assert_eq!(r, Applied::Live { all_certs: false });
        let v = std::fs::read_to_string(d.path().join("etc/nginx/conf.d/firstboot-apps/shop.conf"))
            .unwrap();
        assert!(v.contains("firstboot-acme.conf") && !v.contains("listen 443"));
        assert!(s.called("nginx -t") && s.called("systemctl reload nginx"));
    }

    #[test]
    fn with_a_certificate_it_serves_https() {
        let (mut cx, d, _s) = cx_with(FakeSys::new());
        let c = d.path().join("etc/firstboot/certs/shop.example.com");
        std::fs::create_dir_all(&c).unwrap();
        std::fs::write(c.join("fullchain.pem"), "x").unwrap();
        std::fs::write(c.join("privkey.pem"), "x").unwrap();
        assert_eq!(
            attach(
                &mut cx,
                "shop",
                &["shop.example.com".into()],
                "127.0.0.1:18001"
            )
            .unwrap(),
            Applied::Live { all_certs: true }
        );
        assert!(std::fs::read_to_string(
            d.path().join("etc/nginx/conf.d/firstboot-apps/shop.conf")
        )
        .unwrap()
        .contains("listen 443"));
    }

    #[test]
    fn a_bad_file_is_put_back() {
        let (mut cx, d, _s) = cx_with(FakeSys::new().on(
            "nginx -t",
            Out::with(1, "", "nginx: [emerg] unexpected end of file"),
        ));
        let r = attach(
            &mut cx,
            "shop",
            &["shop.example.com".into()],
            "127.0.0.1:18001",
        )
        .unwrap();
        assert!(matches!(r, Applied::Refused(_)));
        assert!(!d
            .path()
            .join("etc/nginx/conf.d/firstboot-apps/shop.conf")
            .exists());
    }

    #[test]
    fn without_nginx_it_is_said_not_crashed() {
        let (mut cx, _d, _s) = cx_with(FakeSys::new().missing("nginx"));
        assert_eq!(
            attach(
                &mut cx,
                "shop",
                &["shop.example.com".into()],
                "127.0.0.1:18001"
            )
            .unwrap(),
            Applied::NoNginx
        );
    }
}
