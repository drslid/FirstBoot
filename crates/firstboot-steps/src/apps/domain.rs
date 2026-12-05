//! Step 13: the domain wizard (plan 4.4.1), the same code at install time and, later, in the panel.
//!
//! Three ways to a working HTTPS name, chosen by the answers (`domain`, `extra["domain_mode"]`):
//! * `own`: the user's own domain. FirstBoot says exactly which two `A` records to enter at the provider, then checks
//!   them through public resolvers and stops (exit code 3) until they are right. No API token, no delegation.
//! * `desec`: a free deSEC name. With a token (`extra["desec_token"]`) FirstBoot creates the records itself.
//! * `sslip`: a test name on sslip.io (`<ip with dashes>.sslip.io`), no sign-up, not for production.
//!
//! Once the records are verified, a certificate is requested from the CA's staging directory first and then, if that
//! worked, from the real one (HTTP-01 through the webroot nginx serves). The state of the wizard is kept in
//! `/var/lib/firstboot/domain.json`, so the step can be left and resumed.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use firstboot_acme as acme;
use firstboot_core::{Ctx, Risk, Step, StepError, Tag};
use serde::{Deserialize, Serialize};

use super::dns::{self, PublicResolvers};
use super::proxy::{self, Body, Site, CERTS_DIR, PLACEHOLDER_ROOT, WEBROOT};
use super::util::{self, extra};

const STATE: &str = "/var/lib/firstboot/domain.json";
const LEDGER: &str = "/var/lib/firstboot/acme-ledger.json";
const ACCOUNT_DIR: &str = "/var/lib/firstboot/acme";
const STAGING_CERTS: &str = "/etc/firstboot/certs-staging";
const TIMER: &str = "firstboot-cert-renew.timer";
const TIMER_FILE: &str = "/etc/systemd/system/firstboot-cert-renew.timer";
const SERVICE_FILE: &str = "/etc/systemd/system/firstboot-cert-renew.service";
const DESEC_API: &str = "https://desec.io/api/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Own,
    Desec,
    Sslip,
    Skipped,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub mode: Mode,
    pub name: String,
    pub public_ip: String,
    #[serde(default)]
    pub records_created: bool,
    #[serde(default)]
    pub dns_verified_at: Option<u64>,
    #[serde(default)]
    pub staging_ok_at: Option<u64>,
    #[serde(default)]
    pub issued_at: Option<u64>,
    /// The ACME directory the real certificate came from.
    #[serde(default)]
    pub directory: String,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------------------------------
// Which way, which name (pure)

/// The way to a name, from the answers. `None` means that nothing was chosen yet.
pub fn choose_mode(
    domain: Option<&str>,
    explicit: Option<&str>,
    has_token: bool,
) -> Result<Option<Mode>> {
    match explicit.map(|m| m.trim().to_ascii_lowercase()).as_deref() {
        Some("own") => return Ok(Some(Mode::Own)),
        Some("desec") => return Ok(Some(Mode::Desec)),
        Some("sslip") => return Ok(Some(Mode::Sslip)),
        Some("skip") => return Ok(Some(Mode::Skipped)),
        Some(other) => bail!("`domain_mode` is `{other}`; it must be own, desec, sslip or skip"),
        None => {}
    }
    Ok(domain.map(|d| {
        let d = d.trim().to_ascii_lowercase();
        if d.ends_with(".sslip.io") {
            Mode::Sslip
        } else if d.ends_with(".dedyn.io") || has_token {
            Mode::Desec
        } else {
            Mode::Own
        }
    }))
}

/// `203.0.113.10` becomes `203-0-113-10.sslip.io`.
pub fn sslip_name(ip: Ipv4Addr) -> String {
    format!("{}.sslip.io", ip.to_string().replace('.', "-"))
}

/// What the user must enter at their DNS provider, in plain words, one line each.
pub fn records_text(
    name: &str,
    ip: Ipv4Addr,
    ipv6: Option<&str>,
    provider: Option<&str>,
) -> Vec<String> {
    let mut v = vec![match provider {
        Some(p) => {
            format!("Your DNS seems to be at {p}. Open the DNS zone of {name} there and add:")
        }
        None => format!("Open the DNS zone of {name} at your DNS provider and add:"),
    }];
    v.push(format!("    A      {name:<28} {ip}"));
    v.push(format!("    A      {:<28} {ip}", format!("*.{name}")));
    if let Some(v6) = ipv6 {
        v.push(format!("    AAAA   {name:<28} {v6}"));
        v.push(format!("    AAAA   {:<28} {v6}", format!("*.{name}")));
    }
    v.push(
        "  Optional and recommended, so that only Let's Encrypt may issue for this name:".into(),
    );
    v.push(format!("    CAA    {name:<28} 0 issue \"letsencrypt.org\""));
    v.push(
        "  Use a short TTL (300 seconds) while you set this up. FirstBoot needs no API token and no delegation:".into(),
    );
    v.push("  it only checks the records, and certificates are issued through port 80.".into());
    v
}

pub fn renew_service() -> String {
    "# Written by FirstBoot (step 13).\n[Unit]\nDescription=Renew FirstBoot certificates (ACME, follows ARI)\n\n[Service]\nType=oneshot\nExecStart=/usr/local/bin/firstboot cert renew\n".to_string()
}

pub fn renew_timer() -> String {
    "# Written by FirstBoot (step 13). Twice a day; ARI or two thirds of the lifetime decide whether a certificate is renewed.\n[Unit]\nDescription=Renew FirstBoot certificates twice a day\n\n[Timer]\nOnCalendar=*-*-* 03,15:00:00\nRandomizedDelaySec=1h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n".to_string()
}

// ---------------------------------------------------------------------------------------------------------------------
// The quota ledger (safety rule 9: count before the call)

/// How many attempts of this name and of all names are allowed. Let's Encrypt allows 5 failed validations per name per
/// hour; the ledger stays well inside that, and inside the limit of new orders per day.
pub const MAX_PER_NAME_PER_HOUR: usize = 4;
pub const MAX_PER_DAY: usize = 20;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ledger {
    pub attempts: Vec<(String, u64)>,
}

impl Ledger {
    pub fn prune(&mut self, now: u64) {
        self.attempts
            .retain(|(_, t)| now.saturating_sub(*t) < 86_400);
    }

    pub fn allow(&self, name: &str, now: u64) -> Result<(), String> {
        let last_hour = self
            .attempts
            .iter()
            .filter(|(n, t)| n == name && now.saturating_sub(*t) < 3_600)
            .count();
        if last_hour >= MAX_PER_NAME_PER_HOUR {
            return Err(format!("{last_hour} certificate requests for {name} in the last hour; waiting protects you from the CA's limit on failed validations"));
        }
        let today = self
            .attempts
            .iter()
            .filter(|(_, t)| now.saturating_sub(*t) < 86_400)
            .count();
        if today >= MAX_PER_DAY {
            return Err(format!("{today} certificate requests in the last 24 hours (the daily cap is {MAX_PER_DAY})"));
        }
        Ok(())
    }

    pub fn record(&mut self, name: &str, now: u64) {
        self.attempts.push((name.to_string(), now));
        self.prune(now);
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// deSEC

pub struct Desec {
    base: String,
    token: String,
}

impl Desec {
    pub fn new(base: &str, token: &str) -> Desec {
        Desec {
            base: base.trim_end_matches('/').to_string(),
            token: token.to_string(),
        }
    }

    fn call(&self, method: &str, path: &str, body: Option<&str>) -> Result<(u16, String)> {
        acme::init_tls();
        let mut cfg = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(20)));
        if self.base.starts_with("http://127.0.0.1") || self.base.starts_with("http://localhost") {
            // A local server (a test) is never reached through the environment's proxy.
            cfg = cfg.proxy(None);
        }
        let agent: ureq::Agent = cfg.build().into();
        let url = format!("{}{}", self.base, path);
        let auth = format!("Token {}", self.token);
        let mut resp = match (method, body) {
            ("GET", _) => agent.get(&url).header("Authorization", &auth).call(),
            ("POST", Some(b)) => agent
                .post(&url)
                .header("Authorization", &auth)
                .content_type("application/json")
                .send(b),
            ("PUT", Some(b)) => agent
                .put(&url)
                .header("Authorization", &auth)
                .content_type("application/json")
                .send(b),
            _ => bail!("unsupported request"),
        }
        // The error text of the HTTP library may carry the URL, never the token (it is only in a header).
        .map_err(|e| anyhow!("cannot reach deSEC at {}: {e}", self.base))?;
        let status = resp.status().as_u16();
        Ok((status, resp.body_mut().read_to_string().unwrap_or_default()))
    }

    /// Makes sure the zone `name` exists in the account (a `dedyn.io` name is created on first use).
    pub fn ensure_domain(&self, name: &str) -> Result<()> {
        let (code, _) = self.call("GET", &format!("/domains/{name}/"), None)?;
        match code {
            200 => return Ok(()),
            401 | 403 => return Err(Self::bad_token()),
            404 => {}
            other => bail!("deSEC answered {other} when asked for {name}"),
        }
        let (code, body) = self.call(
            "POST",
            "/domains/",
            Some(&serde_json::json!({"name": name}).to_string()),
        )?;
        match code {
            201 => Ok(()),
            401 | 403 => Err(Self::bad_token()),
            400 | 409 => bail!("deSEC refuses to create {name}: the name is taken, not allowed, or your account has no room for another ({})", short(&body)),
            other => bail!("deSEC answered {other} when creating {name} ({})", short(&body)),
        }
    }

    /// Sets the `A` record of the name and the wildcard under it, in one request, replacing what was there.
    pub fn put_addresses(&self, name: &str, ip: Ipv4Addr) -> Result<()> {
        let rr = |sub: &str| serde_json::json!({"subname": sub, "type": "A", "ttl": 3600, "records": [ip.to_string()]});
        let body = serde_json::Value::Array(vec![rr(""), rr("*")]).to_string();
        let (code, text) = self.call("PUT", &format!("/domains/{name}/rrsets/"), Some(&body))?;
        match code {
            200 | 201 => Ok(()),
            401 | 403 => Err(Self::bad_token()),
            other => bail!(
                "deSEC answered {other} when setting the records of {name} ({})",
                short(&text)
            ),
        }
    }

    fn bad_token() -> anyhow::Error {
        anyhow!(
            "deSEC does not accept the token: check that it is complete and that its policy allows managing this name"
        )
    }
}

fn short(body: &str) -> String {
    body.chars().filter(|c| !c.is_control()).take(200).collect()
}

// ---------------------------------------------------------------------------------------------------------------------
// The step

pub struct DomainWizard;

fn load_state(ctx: &Ctx) -> Result<Option<State>> {
    util::read_json(ctx, STATE)
}

fn save_state(ctx: &Ctx, st: &State) -> Result<()> {
    util::write_json(ctx, STATE, st, 0o644).map(|_| ())
}

pub(crate) fn acme_config(ctx: &Ctx, production: bool) -> acme::Config {
    let directory = match extra(ctx, "acme_directory") {
        Some(d) => d.to_string(),
        None if production => acme::LETSENCRYPT_PRODUCTION.to_string(),
        None => acme::LETSENCRYPT_STAGING.to_string(),
    };
    acme::Config {
        directory_url: directory,
        contact: extra(ctx, "email").map(String::from),
        webroot: ctx.path(WEBROOT),
        certs_dir: ctx.path(if production { CERTS_DIR } else { STAGING_CERTS }),
        account_dir: ctx.path(ACCOUNT_DIR),
        ca_file: extra(ctx, "acme_ca_file").map(PathBuf::from),
    }
}

/// Only the real Let's Encrypt is rate limited; a test CA is not counted.
fn counted(cfg: &acme::Config) -> bool {
    cfg.directory_url.contains("letsencrypt.org")
}

fn cert_status(ctx: &Ctx, name: &str) -> Option<(acme::CertInfo, acme::Due)> {
    let info =
        acme::cert::read_info(&ctx.path(&format!("{CERTS_DIR}/{name}/fullchain.pem"))).ok()?;
    let due = acme::lifetime_due(&info, acme::now());
    Some((info, due))
}

fn date(ts: i64) -> String {
    // Days since 1970 to a civil date (Howard Hinnant's algorithm), UTC.
    let days = ts.div_euclid(86_400) + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{:02}-{:02}", if m <= 2 { y + 1 } else { y }, m, d)
}

impl Step for DomainWizard {
    fn id(&self) -> &'static str {
        "13"
    }
    fn title(&self) -> &'static str {
        "Domain"
    }
    fn risk(&self) -> Risk {
        Risk::Careful
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        let Some(st) = load_state(ctx)? else {
            return Ok(None);
        };
        // A different answer than the recorded one means a new name to set up (the wizard also adds names later).
        let wanted = choose_mode(
            ctx.answers.domain.as_deref(),
            extra(ctx, "domain_mode"),
            extra(ctx, "desec_token").is_some(),
        )?;
        if wanted.is_some() && wanted != Some(st.mode) {
            return Ok(None);
        }
        if let Some(d) = ctx.answers.domain.as_deref() {
            if st.mode != Mode::Skipped
                && d.trim().trim_end_matches('.').to_ascii_lowercase() != st.name
            {
                return Ok(None);
            }
        }
        if st.mode == Mode::Skipped {
            return Ok(Some(
                "skipped by choice: no domain; add one later with `firstboot domain add`".into(),
            ));
        }
        let Some((info, due)) = cert_status(ctx, &st.name) else {
            return Ok(None);
        };
        if st.issued_at.is_none()
            || due.is_due()
            || ctx.read(&proxy::site_path(&st.name))?.is_none()
            || !util::unit_active(ctx, "nginx.service")
        {
            return Ok(None);
        }
        Ok(Some(format!(
            "{} serves HTTPS, certificate valid until {} ({})",
            st.name,
            date(info.not_after),
            mode_word(st.mode)
        )))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let token = extra(ctx, "desec_token").map(String::from);
        let mode = match choose_mode(ctx.answers.domain.as_deref(), extra(ctx, "domain_mode"), token.is_some())? {
            Some(m) => m,
            None => {
                return Err(StepError::Waiting(
                    "no domain chosen yet: set the answer `domain` (your own name, a free deSEC name, or a test name on sslip.io), or `domain_mode: skip`. The steps that need HTTPS wait until then".into(),
                ))
            }
        };
        if mode == Mode::Skipped {
            save_state(
                ctx,
                &State {
                    mode,
                    name: String::new(),
                    public_ip: String::new(),
                    records_created: false,
                    dns_verified_at: None,
                    staging_ok_at: None,
                    issued_at: None,
                    directory: String::new(),
                },
            )?;
            return Ok(
                "skipped by choice: no domain; add one later with `firstboot domain add`".into(),
            );
        }

        let (ip, warn) = util::public_ipv4(ctx)?;
        if let Some(w) = warn {
            ctx.ui.line(Tag::Warn, "public address", Some(&w));
        }
        let name = match (mode, ctx.answers.domain.as_deref()) {
            (Mode::Sslip, None) => sslip_name(ip),
            (_, Some(d)) => d.trim().trim_end_matches('.').to_ascii_lowercase(),
            (_, None) => return Err(StepError::Refused("the answer `domain` is missing".into())),
        };
        dns::ensure_name(&name).map_err(|e| StepError::Refused(format!("{e:#}")))?;
        if mode == Mode::Sslip && name != sslip_name(ip) {
            ctx.ui.line(
                Tag::Warn,
                "sslip.io name",
                Some(&format!("{name} does not spell this server's address ({ip}); the check below will say so")),
            );
        }

        let mut st = match load_state(ctx)? {
            Some(s) if s.name == name && s.mode == mode && s.public_ip == ip.to_string() => s,
            _ => State {
                mode,
                name: name.clone(),
                public_ip: ip.to_string(),
                records_created: false,
                dns_verified_at: None,
                staging_ok_at: None,
                issued_at: None,
                directory: String::new(),
            },
        };

        // 1. The records.
        if mode == Mode::Desec && !st.records_created {
            let Some(token) = token else {
                return Err(StepError::Waiting(format!(
                    "a free name at deSEC needs your token: sign up at https://desec.io/signup (a captcha and an e-mail confirmation, done in your browser), create a token for {name}, and give it as the answer `desec_token`"
                )));
            };
            let api = Desec::new(extra(ctx, "desec_api").unwrap_or(DESEC_API), &token);
            api.ensure_domain(&name)?;
            api.put_addresses(&name, ip)?;
            st.records_created = true;
            save_state(ctx, &st)?;
            ctx.ui.line(
                Tag::Ok,
                "deSEC records",
                Some(&format!("A {name} and *.{name} set to {ip}")),
            );
        }

        // 2. Verification through public resolvers; this gates everything that follows.
        if st.dns_verified_at.is_none() {
            let resolver = PublicResolvers::default();
            let wait: u64 = extra(ctx, "dns_wait_seconds")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let probe = dns::probe_label();
            let mut check = dns::check_records(&resolver, &name, &probe, &[ip]);
            if !check.ok && wait > 0 {
                util::wait_until(wait, || {
                    check = dns::check_records(&resolver, &name, &probe, &[ip]);
                    std::thread::sleep(Duration::from_secs(5));
                    check.ok
                });
            }
            if !check.ok {
                if mode == Mode::Own {
                    for line in records_text(&name, ip, extra(ctx, "public_ipv6"), check.provider) {
                        ctx.ui.note(&line);
                    }
                }
                return Err(StepError::Waiting(format!(
                    "the records of {name} are not right yet: {}. Fix this, then run `firstboot setup` again; the steps that need HTTPS wait for it",
                    check.problems.join("; ")
                )));
            }
            st.dns_verified_at = Some(now());
            save_state(ctx, &st)?;
            ctx.ui.line(
                Tag::Ok,
                "DNS",
                Some(&format!(
                    "{name} and *.{name} resolve to {ip} (public resolvers)"
                )),
            );
        }

        // 3. The proxy must be there to answer the challenge.
        let proxy_step = proxy::Proxy;
        if proxy_step.check(ctx)?.is_none() {
            ctx.ui.line(
                Tag::Run,
                "reverse proxy is not ready: installing it first",
                None,
            );
            proxy_step.apply(ctx)?;
            proxy_step.verify(ctx)?;
        }
        if !ctx.dry_run {
            // The webroot must be where the CA's request ends up: tell the user early if port 80 is closed.
            let probe = format!("fb-{}", now());
            let dir = ctx.path(&format!("{WEBROOT}/.well-known/acme-challenge"));
            std::fs::create_dir_all(&dir).map_err(anyhow::Error::from)?;
            util::set_mode(&dir, 0o755)?;
            std::fs::write(dir.join(&probe), "ok").map_err(anyhow::Error::from)?;
            let seen = proxy::raw_http(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80),
                &name,
                &format!("/.well-known/acme-challenge/{probe}"),
            );
            let _ = std::fs::remove_file(dir.join(&probe));
            if !matches!(seen, Ok((200, _))) {
                return Err(StepError::Failed(anyhow!(
                    "nginx does not serve the ACME webroot on port 80 for {name}: {seen:?}"
                )));
            }
        }

        // 4. Staging first, then the real certificate.
        let staging = acme_config(ctx, false);
        let production = acme_config(ctx, true);
        let mut ledger: Ledger = util::read_json(ctx, LEDGER)?.unwrap_or_default();
        let existing = cert_status(ctx, &name);
        let need_real = existing
            .as_ref()
            .map(|(_, due)| due.is_due())
            .unwrap_or(true);
        if need_real {
            if st.staging_ok_at.is_none() {
                if counted(&staging) {
                    ledger.allow(&name, now()).map_err(StepError::Waiting)?;
                    ledger.record(&name, now());
                    util::write_json(ctx, LEDGER, &ledger, 0o600)?;
                }
                ctx.ui.line(
                    Tag::Run,
                    "certificate (staging)",
                    Some(&format!(
                        "asking {} for a test certificate for {name}",
                        staging.directory_url
                    )),
                );
                acme::issue(&staging, &name).map_err(|e| {
                    StepError::Failed(
                        e.context("the test certificate was refused: nothing was changed in the real CA's records"),
                    )
                })?;
                st.staging_ok_at = Some(now());
                save_state(ctx, &st)?;
            }
            if counted(&production) {
                ledger.allow(&name, now()).map_err(StepError::Waiting)?;
                ledger.record(&name, now());
                util::write_json(ctx, LEDGER, &ledger, 0o600)?;
            }
            ctx.ui.line(
                Tag::Run,
                "certificate",
                Some(&format!(
                    "asking {} for the real certificate for {name}",
                    production.directory_url
                )),
            );
            let issued = acme::issue(&production, &name).map_err(StepError::Failed)?;
            st.issued_at = Some(now());
            st.directory = production.directory_url.clone();
            save_state(ctx, &st)?;
            ctx.ui.line(
                Tag::Ok,
                "certificate",
                Some(&format!(
                    "{name} valid until {}",
                    date(issued.info.not_after)
                )),
            );
            if !ctx.dry_run {
                let _ = std::fs::remove_dir_all(ctx.path(&format!("{STAGING_CERTS}/{name}")));
            }
        } else if st.issued_at.is_none() {
            st.issued_at = Some(now());
            st.directory = production.directory_url.clone();
            save_state(ctx, &st)?;
        }

        // 5. The site, the reload, the renewal timer.
        let settings = proxy::settings(ctx)?;
        let version =
            proxy::nginx_version(ctx).ok_or_else(|| anyhow!("`nginx -v` gives no version"))?;
        let site = Site {
            names: vec![name.clone()],
            body: Body::Static {
                root: PLACEHOLDER_ROOT.into(),
            },
            hsts: false,
            vpn_only: false,
        };
        ctx.write_file(
            &proxy::site_path(&name),
            &proxy::render_site(&site, &settings, version)?,
            0o644,
        )?;
        let t = ctx.query("nginx", &["-t"])?;
        if !t.ok() {
            return Err(StepError::Failed(anyhow!(
                "`nginx -t` rejects the site of {name}: {}",
                t.stderr.trim()
            )));
        }
        ctx.run_ok("systemctl", &["reload", "nginx.service"])?;
        let svc = ctx.write_file(SERVICE_FILE, &renew_service(), 0o644)?;
        let tim = ctx.write_file(TIMER_FILE, &renew_timer(), 0o644)?;
        if svc || tim {
            util::daemon_reload(ctx)?;
        }
        util::enable_now(ctx, TIMER, false)?;

        let (info, _) = cert_status(ctx, &name)
            .ok_or_else(|| anyhow!("the certificate of {name} is not on disk"))?;
        Ok(format!(
            "{name} serves HTTPS, certificate valid until {} ({})",
            date(info.not_after),
            mode_word(mode)
        ))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let Some(st) = load_state(ctx)? else {
            return Err(StepError::Failed(anyhow!(
                "the domain state was not written"
            )));
        };
        if st.mode == Mode::Skipped {
            return Ok(());
        }
        let Some((info, _)) = cert_status(ctx, &st.name) else {
            return Err(StepError::Failed(anyhow!(
                "no certificate on disk for {}",
                st.name
            )));
        };
        if !info.names.contains(&st.name) {
            return Err(StepError::Failed(anyhow!(
                "the certificate on disk does not name {}",
                st.name
            )));
        }
        let resolve = format!("{}:443:127.0.0.1", st.name);
        let url = format!("https://{}/", st.name);
        let mut args = vec![
            "-sS",
            "--noproxy",
            "*",
            "--max-time",
            "10",
            "--resolve",
            &resolve,
            "-w",
            "\n%{http_code}",
        ];
        let ca = extra(ctx, "tls_ca_file").map(String::from);
        if let Some(ca) = &ca {
            args.extend(["--cacert", ca]);
        }
        args.push(&url);
        let out = ctx.query("curl", &args)?;
        if !out.ok() || !out.stdout.trim_end().ends_with("200") || !out.stdout.contains("FirstBoot")
        {
            return Err(StepError::Failed(anyhow!(
                "https://{} does not answer correctly from this server: {}{}",
                st.name,
                out.stderr.trim(),
                out.stdout.lines().last().unwrap_or("")
            )));
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let st = load_state(ctx)?;
        let wanted = ctx
            .answers
            .domain
            .as_deref()
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());
        // A name that was finished by an earlier run keeps its site, its state and its timer: only this run failed.
        let finished_before =
            matches!((&st, &wanted), (Some(s), Some(w)) if s.issued_at.is_some() && &s.name == w);
        if finished_before {
            return Ok(());
        }
        if let Some(name) = wanted.filter(|n| !n.is_empty()) {
            ctx.restore_file(&proxy::site_path(&name))?;
        }
        if st.as_ref().map(|s| s.issued_at.is_none()).unwrap_or(true) {
            for f in [STATE, SERVICE_FILE, TIMER_FILE] {
                ctx.restore_file(f)?;
            }
            util::stop_disable(ctx, TIMER);
            util::daemon_reload(ctx)?;
        }
        if util::unit_active(ctx, "nginx.service") && ctx.query("nginx", &["-t"])?.ok() {
            let _ = ctx.run("systemctl", &["reload", "nginx.service"]);
        }
        // The certificates and the quota ledger stay: the certificates are valid, and forgetting the ledger
        // would hide how much of the CA's rate limit was used.
        Ok(())
    }
}

fn mode_word(m: Mode) -> &'static str {
    match m {
        Mode::Own => "own domain",
        Mode::Desec => "deSEC",
        Mode::Sslip => "sslip.io test name",
        Mode::Skipped => "skipped",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[test]
    fn the_way_is_chosen_from_the_answers() {
        assert_eq!(choose_mode(None, None, false).unwrap(), None);
        assert_eq!(
            choose_mode(Some("example.com"), None, false).unwrap(),
            Some(Mode::Own)
        );
        assert_eq!(
            choose_mode(Some("myserver.dedyn.io"), None, false).unwrap(),
            Some(Mode::Desec)
        );
        assert_eq!(
            choose_mode(Some("example.com"), None, true).unwrap(),
            Some(Mode::Desec),
            "a token means deSEC"
        );
        assert_eq!(
            choose_mode(Some("203-0-113-10.sslip.io"), None, false).unwrap(),
            Some(Mode::Sslip)
        );
        assert_eq!(
            choose_mode(None, Some("sslip"), false).unwrap(),
            Some(Mode::Sslip)
        );
        assert_eq!(
            choose_mode(Some("example.com"), Some("skip"), false).unwrap(),
            Some(Mode::Skipped)
        );
        assert!(choose_mode(Some("example.com"), Some("maybe"), false).is_err());
    }

    #[test]
    fn sslip_names_spell_the_address() {
        assert_eq!(
            sslip_name(Ipv4Addr::new(203, 0, 113, 10)),
            "203-0-113-10.sslip.io"
        );
    }

    #[test]
    fn the_two_records_are_told_exactly() {
        let t = records_text(
            "example.com",
            Ipv4Addr::new(203, 0, 113, 10),
            None,
            Some("OVH"),
        )
        .join("\n");
        assert!(t.contains("at OVH"), "{t}");
        assert!(t.contains("A      example.com") && t.contains("203.0.113.10"));
        assert!(t.contains("*.example.com") && t.contains("CAA"));
        assert!(
            !t.contains("AAAA"),
            "no IPv6 record without an IPv6 address"
        );
        assert!(records_text(
            "example.com",
            Ipv4Addr::new(203, 0, 113, 10),
            Some("2001:db8::1"),
            None
        )
        .join("\n")
        .contains("AAAA   example.com"));
    }

    #[test]
    fn the_ledger_counts_before_the_call() {
        let mut l = Ledger::default();
        let t = 1_000_000;
        for i in 0..MAX_PER_NAME_PER_HOUR as u64 {
            assert!(l.allow("a.example.com", t + i).is_ok());
            l.record("a.example.com", t + i);
        }
        assert!(
            l.allow("a.example.com", t + 10).is_err(),
            "too many for one name in an hour"
        );
        assert!(
            l.allow("b.example.com", t + 10).is_ok(),
            "another name is fine"
        );
        assert!(
            l.allow("a.example.com", t + 3_700).is_ok(),
            "an hour later it is fine again"
        );
        let mut many = Ledger::default();
        for i in 0..MAX_PER_DAY as u64 {
            many.record(&format!("n{i}.example.com"), t + i);
        }
        assert!(
            many.allow("new.example.com", t + 100).is_err(),
            "the daily cap"
        );
        many.prune(t + 90_000);
        assert!(many.attempts.is_empty(), "old entries are dropped");
    }

    #[test]
    fn dates_are_right() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(1_796_483_000), "2026-12-05");
        assert_eq!(date(951_782_400), "2000-02-29");
    }

    #[test]
    fn timer_runs_twice_a_day_and_survives_a_reboot() {
        let t = renew_timer();
        assert!(
            t.contains("03,15:00:00")
                && t.contains("Persistent=true")
                && t.contains("RandomizedDelaySec")
        );
        assert!(renew_service().contains("firstboot cert renew"));
    }

    /// A tiny server that answers the scripted responses in order and records what it was asked.
    fn mock(responses: Vec<(u16, &'static str)>) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        std::thread::spawn(move || {
            for (code, body) in responses {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = vec![0u8; 8192];
                let mut got = Vec::new();
                loop {
                    let n = s.read(&mut buf).unwrap();
                    got.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&got).to_string();
                    if let Some(h) = text.find("\r\n\r\n") {
                        let len = text[..h]
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if got.len() >= h + 4 + len {
                            break;
                        }
                    }
                    if n == 0 {
                        break;
                    }
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&got).to_string());
                write!(s, "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        });
        (format!("http://{addr}"), seen)
    }

    #[test]
    fn desec_creates_the_zone_and_both_records() {
        let (base, seen) = mock(vec![(404, "{}"), (201, "{}"), (200, "[]")]);
        let api = Desec::new(&base, "secret-token-123");
        api.ensure_domain("myserver.dedyn.io").unwrap();
        api.put_addresses("myserver.dedyn.io", Ipv4Addr::new(203, 0, 113, 10))
            .unwrap();
        let reqs = seen.lock().unwrap().clone();
        assert!(reqs[0].starts_with("GET /domains/myserver.dedyn.io/ "));
        assert!(
            reqs[1].starts_with("POST /domains/ ")
                && reqs[1].contains("\"name\":\"myserver.dedyn.io\"")
        );
        assert!(reqs[2].starts_with("PUT /domains/myserver.dedyn.io/rrsets/ "));
        assert!(
            reqs[2].contains("\"subname\":\"*\"")
                && reqs[2].contains("\"subname\":\"\"")
                && reqs[2].contains("203.0.113.10")
        );
        assert!(reqs.iter().all(|r| r
            .to_ascii_lowercase()
            .contains("authorization: token secret-token-123")));
    }

    #[test]
    fn desec_errors_never_show_the_token() {
        let (base, _) = mock(vec![(403, "{\"detail\":\"Invalid token.\"}")]);
        let err = Desec::new(&base, "secret-token-123")
            .ensure_domain("x.dedyn.io")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("does not accept the token") && !err.contains("secret-token-123"),
            "{err}"
        );
        let err = Desec::new("http://127.0.0.1:1", "secret-token-123")
            .ensure_domain("x.dedyn.io")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("secret-token-123"), "{err}");
    }

    #[test]
    fn desec_name_taken_is_said_in_plain_words() {
        let (base, _) = mock(vec![
            (404, "{}"),
            (
                400,
                "{\"name\":[\"This domain name conflicts with an existing zone.\"]}",
            ),
        ]);
        let err = Desec::new(&base, "t")
            .ensure_domain("x.dedyn.io")
            .unwrap_err()
            .to_string();
        assert!(err.contains("the name is taken"), "{err}");
    }

    #[test]
    fn without_an_answer_the_step_waits_and_does_not_touch_the_machine() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        let err = DomainWizard.apply(&mut ctx).unwrap_err();
        assert!(matches!(err, StepError::Waiting(_)), "{err}");
        assert!(ctx.commands.is_empty() && !ctx.path(STATE).exists());
    }

    #[test]
    fn skipping_is_remembered_and_checked() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        ctx.answers
            .extra
            .insert("domain_mode".into(), "skip".into());
        assert!(DomainWizard.check(&mut ctx).unwrap().is_none());
        DomainWizard.apply(&mut ctx).unwrap();
        assert!(DomainWizard
            .check(&mut ctx)
            .unwrap()
            .unwrap()
            .contains("skipped"));
        DomainWizard.verify(&mut ctx).unwrap();
    }

    #[test]
    fn a_wildcard_domain_answer_is_refused_before_anything_happens() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        ctx.answers.domain = Some("*.example.com".into());
        ctx.answers
            .extra
            .insert("public_ip".into(), "203.0.113.10".into());
        assert!(matches!(
            DomainWizard.apply(&mut ctx),
            Err(StepError::Refused(_))
        ));
        assert!(ctx.commands.is_empty());
    }
}
