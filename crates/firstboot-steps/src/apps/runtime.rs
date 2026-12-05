//! Step 11: the container runtime. Kiri (`kiri-lite`) at the pinned version, with the Docker CLI and the Compose plugin
//! as short-lived programs, a conformance check that runs a real container and a real Compose stack, and Docker Engine
//! from Docker's own apt repository as the fallback when Kiri cannot be installed or does not pass the check.

use std::time::Instant;

use anyhow::{anyhow, Context, Result};
use firstboot_core::{sys, Ctx, Risk, Step, StepError, Tag};
use serde::{Deserialize, Serialize};

use super::components::{self, Arch, Pinned, DOCKER_CLI, DOCKER_COMPOSE, KIRI_LITE};
use super::util::{self, extra};

pub const REPORT: &str = "/etc/firstboot/runtime.json";
const MARKER: &str = "/var/lib/firstboot/runtime-before.json";
const DAEMON_JSON: &str = "/etc/docker/daemon.json";
const CLI_BIN: &str = "/usr/local/bin/docker";
const COMPOSE_BIN: &str = "/usr/local/lib/docker/cli-plugins/docker-compose";
const GUARD_SCRIPT: &str = "/usr/local/lib/firstboot/docker-user-guard";
const GUARD_UNIT_FILE: &str = "/etc/systemd/system/firstboot-docker-user.service";
const GUARD_UNIT: &str = "firstboot-docker-user.service";
/// One line per port the owner confirmed for a non-web app: `tcp 25565`. Empty by default.
pub const GUARD_ALLOW: &str = "/etc/firstboot/docker-user-allow.conf";
const COMPOSE_FILE: &str = "/var/lib/firstboot/conformance/compose.yml";
const COMPOSE_PROJECT: &str = "fbconformance";
const DOCKER_SOURCE: &str = "/etc/apt/sources.list.d/docker.list";
const DOCKER_KEY: &str = "/etc/apt/keyrings/docker.asc";
/// Kiri's own routers for `*.kiri.localhost` bind 127.0.0.1:80 and :443 by default; nginx needs those ports.
const KIRI_HTTP_PORT: u16 = 18080;
const KIRI_HTTPS_PORT: u16 = 18443;
const DOCKER_PACKAGES: &[&str] = &[
    "docker-ce",
    "docker-ce-cli",
    "containerd.io",
    "docker-compose-plugin",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Engine {
    Kiri,
    DockerCe,
}

impl Engine {
    pub fn unit(self) -> &'static str {
        match self {
            Engine::Kiri => "kiri.service",
            Engine::DockerCe => "docker.service",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Engine::Kiri => "Kiri",
            Engine::DockerCe => "Docker Engine",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

impl Check {
    fn new(name: &str, ok: bool, detail: impl Into<String>) -> Check {
        Check {
            name: name.into(),
            ok,
            detail: detail.into(),
        }
    }
}

/// What the step found out and what it chose. Read by `firstboot status`, the panel and the audit. No secret in it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub engine: Engine,
    pub engine_version: String,
    pub compose_version: String,
    pub docker_cli_version: String,
    /// Why Kiri was not used, when it was not.
    pub fallback_reason: Option<String>,
    pub conformance: Vec<Check>,
    /// Median time of `docker run --rm busybox true`, in milliseconds.
    pub run_ms_median: Option<u64>,
    pub at: u64,
}

#[derive(Serialize, Deserialize, Default)]
struct Marker {
    kiri_before: bool,
}

// ---------------------------------------------------------------------------------------------------------------------
// Rendering (pure)

/// The engine's daemon configuration. Kiri reads the same `/etc/docker/daemon.json`; it gets the keys that it is known
/// to honour (none that matter), Docker gets log rotation and the hardened defaults. The answer
/// `docker_classic_storage` selects the classic storage driver.
pub fn render_daemon_json(engine: Engine, classic_storage: bool) -> String {
    let mut m = serde_json::Map::new();
    m.insert("log-driver".into(), "json-file".into());
    m.insert(
        "log-opts".into(),
        serde_json::json!({"max-size": "10m", "max-file": "3"}),
    );
    if engine == Engine::DockerCe {
        m.insert(
            "default-ulimits".into(),
            serde_json::json!({"nofile": {"Name": "nofile", "Hard": 65536, "Soft": 65536}}),
        );
        m.insert("no-new-privileges".into(), true.into());
        m.insert("live-restore".into(), true.into());
        m.insert("userland-proxy".into(), false.into());
        // A published port with no host address binds here, not on every address: the engine publishes ports (iptables
        // DNAT) from its start, before the guard unit below can load. A port meant to be public names `0.0.0.0` itself.
        m.insert("ip".into(), "127.0.0.1".into());
        if classic_storage {
            // Docker 29 stores images through containerd's overlayfs snapshotter, which fails on a host whose own root is
            // an overlay filesystem (a container, the test sandbox). The classic overlay2 driver works there.
            m.insert(
                "features".into(),
                serde_json::json!({"containerd-snapshotter": false}),
            );
        }
    }
    let mut text = serde_json::to_string_pretty(&serde_json::Value::Object(m)).unwrap_or_default();
    text.push('\n');
    text
}

/// A Compose stack that exercises what the catalogue needs: a healthcheck, an internal network, name resolution
/// between services, memory and pid limits, a read-only root, `no-new-privileges` and a restart policy.
pub fn render_conformance_compose() -> String {
    let img = components::IMAGE_BUSYBOX;
    format!(
        "# Written by FirstBoot (step 11) for the conformance check. It is removed again after every run.\n\
name: {COMPOSE_PROJECT}\n\
services:\n\
\x20 web:\n\
\x20   image: {img}\n\
\x20   command: [\"sh\", \"-c\", \"echo conformance-ok > /www/index.html && exec httpd -f -p 8080 -h /www\"]\n\
\x20   mem_limit: 64m\n\
\x20   pids_limit: 64\n\
\x20   read_only: true\n\
\x20   tmpfs: [\"/www\"]\n\
\x20   security_opt: [\"no-new-privileges:true\"]\n\
\x20   restart: unless-stopped\n\
\x20   healthcheck:\n\
\x20     test: [\"CMD\", \"wget\", \"-qO-\", \"http://127.0.0.1:8080/\"]\n\
\x20     interval: 2s\n\
\x20     timeout: 2s\n\
\x20     retries: 15\n\
\x20   networks: [inner]\n\
\x20 client:\n\
\x20   image: {img}\n\
\x20   command: [\"sh\", \"-c\", \"wget -qO- http://web:8080/ | grep -q conformance-ok\"]\n\
\x20   depends_on:\n\
\x20     web:\n\
\x20       condition: service_healthy\n\
\x20   networks: [inner]\n\
networks:\n\
\x20 inner:\n\
\x20   internal: true\n"
    )
}

/// The guard: a new connection that was redirected to a container by a published port (conntrack state DNAT) and does
/// not come from a container bridge, the VPN or a port the owner confirmed is dropped. Everything else passes, so the
/// containers' own traffic (to each other and to the internet, under whatever bridge name an engine uses) is untouched.
pub fn render_guard_script() -> String {
    format!(
        "#!/bin/sh\n\
# Written by FirstBoot (step 11). Published container ports must not bypass the firewall:\n\
# Docker's NAT sends them to the FORWARD chain, past the input rules. DOCKER-USER is checked first.\n\
# Kiri publishes ports from its own process (they go through INPUT, which the firewall step covers) and has no\n\
# DOCKER-USER chain unless a firewall front end asks for one; this script then does nothing.\n\
set -eu\n\
ALLOW={GUARD_ALLOW}\n\
for ipt in iptables ip6tables; do\n\
  command -v \"$ipt\" >/dev/null 2>&1 || continue\n\
  if [ \"${{1:-}}\" = remove ]; then\n\
    while \"$ipt\" -w -D DOCKER-USER -j FIRSTBOOT-GUARD 2>/dev/null; do :; done\n\
    \"$ipt\" -w -F FIRSTBOOT-GUARD 2>/dev/null && \"$ipt\" -w -X FIRSTBOOT-GUARD 2>/dev/null || true\n\
    continue\n\
  fi\n\
  \"$ipt\" -w -n -L DOCKER-USER >/dev/null 2>&1 || continue\n\
  \"$ipt\" -w -N FIRSTBOOT-GUARD 2>/dev/null || \"$ipt\" -w -F FIRSTBOOT-GUARD\n\
  \"$ipt\" -w -A FIRSTBOOT-GUARD -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN\n\
  \"$ipt\" -w -A FIRSTBOOT-GUARD -i docker0 -j RETURN\n\
  \"$ipt\" -w -A FIRSTBOOT-GUARD -i br-+ -j RETURN\n\
  \"$ipt\" -w -A FIRSTBOOT-GUARD -i kiri+ -j RETURN\n\
  \"$ipt\" -w -A FIRSTBOOT-GUARD -i wg0 -j RETURN\n\
  if [ -r \"$ALLOW\" ]; then\n\
    while read -r proto port rest; do\n\
      case \"$proto\" in tcp|udp) ;; *) continue ;; esac\n\
      case \"$port\" in ''|*[!0-9]*) continue ;; esac\n\
      \"$ipt\" -w -A FIRSTBOOT-GUARD -p \"$proto\" -m conntrack --ctorigdstport \"$port\" -j RETURN\n\
    done < \"$ALLOW\"\n\
  fi\n\
  \"$ipt\" -w -A FIRSTBOOT-GUARD -m conntrack --ctstate NEW -m conntrack --ctstate DNAT -j DROP\n\
  \"$ipt\" -w -A FIRSTBOOT-GUARD -j RETURN\n\
  \"$ipt\" -w -C DOCKER-USER -j FIRSTBOOT-GUARD 2>/dev/null || \"$ipt\" -w -I DOCKER-USER 1 -j FIRSTBOOT-GUARD\n\
done\n"
    )
}

/// The guard runs after the engine: `DOCKER-USER` does not exist until the engine creates it, so it cannot be ordered
/// before. The window between the engine's start and this unit is closed by the `ip` default of `daemon.json`.
pub fn render_guard_unit(engine: Engine) -> String {
    let e = engine.unit();
    format!(
        "# Written by FirstBoot (step 11).\n\
[Unit]\n\
Description=FirstBoot guard for published container ports (DOCKER-USER)\n\
After={e} network.target\n\
PartOf={e}\n\
\n\
[Service]\n\
Type=oneshot\n\
RemainAfterExit=yes\n\
ExecStart={GUARD_SCRIPT}\n\
ExecStop={GUARD_SCRIPT} remove\n\
\n\
[Install]\n\
WantedBy={e}\n"
    )
}

/// `deb [arch=amd64 signed-by=...] https://download.docker.com/linux/ubuntu noble stable`
pub fn render_docker_source(arch: Arch, distro: &str, codename: &str) -> String {
    let deb_arch = match arch {
        Arch::X86_64 => "amd64",
        Arch::Aarch64 => "arm64",
    };
    format!(
        "deb [arch={deb_arch} signed-by={DOCKER_KEY}] https://download.docker.com/linux/{distro} {codename} stable\n"
    )
}

/// The distribution name Docker's repository uses, and its codename. `None` when it is neither Debian nor Ubuntu.
pub fn docker_repo_target(
    os: &std::collections::HashMap<String, String>,
) -> Option<(String, String)> {
    let id = os.get("ID").map(String::as_str)?;
    let distro = match id {
        "ubuntu" | "debian" => id.to_string(),
        _ => {
            let like = os.get("ID_LIKE")?;
            if like.split_whitespace().any(|l| l == "ubuntu") {
                "ubuntu".into()
            } else if like.split_whitespace().any(|l| l == "debian") {
                "debian".into()
            } else {
                return None;
            }
        }
    };
    let codename = os
        .get("UBUNTU_CODENAME")
        .filter(|c| distro == "ubuntu" && !c.is_empty())
        .or_else(|| os.get("VERSION_CODENAME"))
        .filter(|c| !c.is_empty())?;
    Some((distro, codename.clone()))
}

/// Reads `docker inspect --format '{{json .HostConfig}}'` of the conformance web container.
/// (Log rotation is judged by behaviour in `log_checks`: Kiri caps logs by itself and ignores `log-opts` of daemon.json.)
pub fn host_config_checks(json: &str) -> Vec<Check> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json.trim()) else {
        return vec![Check::new(
            "limits applied",
            false,
            "the engine's answer to `docker inspect` is not JSON",
        )];
    };
    let memory = v["Memory"].as_i64().unwrap_or(0);
    let pids = v["PidsLimit"].as_i64().unwrap_or(0);
    let ro = v["ReadonlyRootfs"].as_bool().unwrap_or(false);
    let nnp = v["SecurityOpt"]
        .as_array()
        .map(|a| {
            a.iter().any(|s| {
                s.as_str()
                    .map(|s| s.starts_with("no-new-privileges"))
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false);
    let restart = v["RestartPolicy"]["Name"].as_str().unwrap_or("");
    vec![
        Check::new(
            "memory and pid limits",
            memory == 64 * 1024 * 1024 && pids == 64,
            format!("memory {memory} bytes, pids {pids}"),
        ),
        Check::new(
            "read-only root and no-new-privileges",
            ro && nnp,
            format!("read-only {ro}, no-new-privileges {nnp}"),
        ),
        Check::new(
            "restart policy",
            restart == "unless-stopped",
            format!("`{restart}`"),
        ),
    ]
}

pub fn summary(checks: &[Check]) -> String {
    let ok = checks.iter().filter(|c| c.ok).count();
    let failed: Vec<String> = checks
        .iter()
        .filter(|c| !c.ok)
        .map(|c| format!("{} ({})", c.name, c.detail))
        .collect();
    if failed.is_empty() {
        format!("{ok} of {} checks passed", checks.len())
    } else {
        format!(
            "{ok} of {} checks passed; failed: {}",
            checks.len(),
            failed.join("; ")
        )
    }
}

pub fn all_ok(checks: &[Check]) -> bool {
    !checks.is_empty() && checks.iter().all(|c| c.ok)
}

/// Same engine, same versions and the same result of every check (times and wording of details do not count).
fn same_outcome(a: &Report, b: &Report) -> bool {
    let key = |r: &Report| {
        (
            r.engine,
            r.engine_version.clone(),
            r.compose_version.clone(),
            r.docker_cli_version.clone(),
            r.fallback_reason.is_some(),
            r.conformance
                .iter()
                .map(|c| (c.name.clone(), c.ok))
                .collect::<Vec<_>>(),
        )
    };
    key(a) == key(b)
}

fn median(mut v: Vec<u64>) -> Option<u64> {
    v.sort_unstable();
    v.get(v.len() / 2).copied()
}

// ---------------------------------------------------------------------------------------------------------------------
// The step

pub struct Runtime;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn classic_storage(ctx: &Ctx) -> bool {
    matches!(
        extra(ctx, "docker_classic_storage"),
        Some("1" | "true" | "yes")
    )
}

fn load_report(ctx: &Ctx) -> Result<Option<Report>> {
    util::read_json(ctx, REPORT)
}

/// The version of an installed package; a package that was removed but not purged does not count.
fn dpkg_version(ctx: &Ctx, pkg: &str) -> Option<String> {
    let o = ctx
        .query("dpkg-query", &["-W", "-f=${Status} ${Version}", pkg])
        .ok()
        .filter(|o| o.ok())?;
    o.stdout
        .trim()
        .strip_prefix("install ok installed ")
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn docker_ok(ctx: &Ctx) -> bool {
    ctx.query("docker", &["info", "--format", "{{.ServerVersion}}"])
        .map(|o| o.ok())
        .unwrap_or(false)
}

fn cmd_out(ctx: &Ctx, prog: &str, args: &[&str]) -> String {
    ctx.query(prog, args)
        .ok()
        .filter(|o| o.ok())
        .map(|o| o.stdout.trim().to_string())
        .unwrap_or_default()
}

impl Step for Runtime {
    fn id(&self) -> &'static str {
        "11"
    }
    fn title(&self) -> &'static str {
        "Runtime"
    }
    fn risk(&self) -> Risk {
        Risk::Careful
    }

    fn check(&self, ctx: &mut Ctx) -> Result<Option<String>, StepError> {
        let Some(r) = load_report(ctx)? else {
            return Ok(None);
        };
        if !util::unit_active(ctx, r.engine.unit()) || !util::unit_active(ctx, GUARD_UNIT) {
            return Ok(None);
        }
        if ctx.read(DAEMON_JSON)?.as_deref()
            != Some(render_daemon_json(r.engine, classic_storage(ctx)).as_str())
        {
            return Ok(None);
        }
        let fb = if r.fallback_reason.is_some() {
            ", fallback"
        } else {
            ""
        };
        Ok(Some(format!(
            "{} {}{fb}, Compose {}, {}",
            r.engine.label(),
            r.engine_version,
            r.compose_version,
            summary(&r.conformance)
        )))
    }

    fn apply(&self, ctx: &mut Ctx) -> Result<String, StepError> {
        let wanted = extra(ctx, "runtime").unwrap_or("kiri").to_string();
        if wanted != "kiri" && wanted != "docker-ce" {
            return Err(StepError::Refused(format!(
                "the answer `runtime` is `{wanted}`; it must be `kiri` or `docker-ce`"
            )));
        }
        if ctx.live() && sys::which("apt-get").is_none() {
            return Err(StepError::Refused(
                "this step installs packages with apt: FirstBoot supports Debian and Ubuntu".into(),
            ));
        }
        let arch = util::arch(ctx)?;
        let marker: Option<Marker> = util::read_json(ctx, MARKER)?;
        if marker.is_none() && load_report(ctx)?.is_none() {
            if let Some(found) = foreign_engine(ctx) {
                return Err(StepError::Refused(format!(
                    "{found} is already on this machine and FirstBoot did not install it. It will not replace an engine it does not own: remove it first, or leave this step out."
                )));
            }
            util::write_json(ctx, MARKER, &Marker { kiri_before: false }, 0o600)?;
        }
        util::apt_install(ctx, &["ca-certificates", "curl", "iptables"])?;

        let mut fallback_reason: Option<String> = None;
        let mut engine = Engine::Kiri;
        let mut checks: Vec<Check> = Vec::new();

        if wanted == "kiri" {
            match install_kiri(ctx, arch) {
                Ok(()) => {
                    checks = conformance(ctx);
                    if !all_ok(&checks) {
                        fallback_reason = Some(format!(
                            "Kiri {} did not pass the conformance check: {}",
                            KIRI_LITE.version,
                            summary(&checks)
                        ));
                    }
                }
                Err(e) => {
                    fallback_reason = Some(format!(
                        "Kiri {} could not be installed: {e:#}",
                        KIRI_LITE.version
                    ))
                }
            }
            if let Some(reason) = &fallback_reason {
                ctx.ui.line(Tag::Warn, "Kiri is not used", Some(reason));
                remove_kiri(ctx);
                engine = Engine::DockerCe;
            }
        } else {
            engine = Engine::DockerCe;
            fallback_reason = Some("Docker Engine was chosen by the answer `runtime`".into());
        }

        if engine == Engine::DockerCe {
            install_docker_ce(ctx, arch)?;
            checks = conformance(ctx);
            if !all_ok(&checks) {
                return Err(StepError::Failed(anyhow!(
                    "Docker Engine does not pass the conformance check either: {}{}",
                    summary(&checks),
                    fallback_reason
                        .as_ref()
                        .map(|r| format!(". Earlier: {r}"))
                        .unwrap_or_default()
                )));
            }
        }

        // The guard rules, for the engine that is running now.
        ctx.write_file(GUARD_SCRIPT, &render_guard_script(), 0o755)?;
        // Created once; after that it belongs to whoever confirms ports, and a new run must not wipe them.
        if ctx.read(GUARD_ALLOW)?.is_none() {
            ctx.write_file(GUARD_ALLOW, "# One `tcp PORT` or `udp PORT` per line: ports the owner confirmed for non-web apps. Managed by FirstBoot.\n", 0o644)?;
        }
        let unit_changed = ctx.write_file(GUARD_UNIT_FILE, &render_guard_unit(engine), 0o644)?;
        if unit_changed {
            util::daemon_reload(ctx)?;
        }
        util::enable_now(ctx, GUARD_UNIT, unit_changed)?;

        let report = Report {
            engine,
            engine_version: match engine {
                Engine::Kiri => dpkg_version(ctx, "kiri-lite").unwrap_or_default(),
                Engine::DockerCe => {
                    cmd_out(ctx, "docker", &["info", "--format", "{{.ServerVersion}}"])
                }
            },
            compose_version: cmd_out(ctx, "docker", &["compose", "version", "--short"]),
            docker_cli_version: cmd_out(
                ctx,
                "docker",
                &["version", "--format", "{{.Client.Version}}"],
            ),
            fallback_reason: fallback_reason.clone(),
            conformance: checks.clone(),
            run_ms_median: bench(ctx),
            at: now(),
        };
        // A second run that finds the same engine, versions and results keeps the file as it is.
        let keep = load_report(ctx)?
            .map(|old| same_outcome(&old, &report))
            .unwrap_or(false);
        let report = if keep {
            load_report(ctx)?.unwrap_or(report)
        } else {
            report
        };
        util::write_json(ctx, REPORT, &report, 0o644)?;
        let tail = match (&fallback_reason, wanted.as_str()) {
            (Some(_), "kiri") => {
                format!(
                    " (fallback: Kiri {} failed its conformance check; details in {REPORT})",
                    KIRI_LITE.version
                )
            }
            (Some(r), _) => format!(" ({r})"),
            _ => String::new(),
        };
        Ok(format!(
            "{} {}, Compose {}, {}{tail}",
            engine.label(),
            report.engine_version,
            report.compose_version,
            summary(&checks)
        ))
    }

    fn verify(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        let Some(r) = load_report(ctx)? else {
            return Err(StepError::Failed(anyhow!(
                "the runtime report was not written"
            )));
        };
        if !util::unit_active(ctx, r.engine.unit()) {
            return Err(StepError::Failed(anyhow!(
                "{} is not running",
                r.engine.unit()
            )));
        }
        if !docker_ok(ctx) {
            return Err(StepError::Failed(anyhow!(
                "`docker info` gets no answer from the engine"
            )));
        }
        if !util::unit_active(ctx, GUARD_UNIT) {
            return Err(StepError::Failed(anyhow!(
                "the DOCKER-USER guard unit is not active"
            )));
        }
        Ok(())
    }

    fn rollback(&self, ctx: &mut Ctx) -> Result<(), StepError> {
        for unit in [
            GUARD_UNIT,
            "kiri.service",
            "docker.service",
            "docker.socket",
        ] {
            util::stop_disable(ctx, unit);
        }
        for f in [
            REPORT,
            GUARD_UNIT_FILE,
            GUARD_SCRIPT,
            GUARD_ALLOW,
            DAEMON_JSON,
            CLI_BIN,
            COMPOSE_BIN,
            DOCKER_SOURCE,
            DOCKER_KEY,
            COMPOSE_FILE,
        ] {
            ctx.restore_file(f)?;
        }
        remove_kiri(ctx);
        let installed: Vec<&str> = DOCKER_PACKAGES
            .iter()
            .copied()
            .filter(|p| util::pkg_installed(ctx, p))
            .collect();
        if !installed.is_empty() {
            let mut args = vec![
                "DEBIAN_FRONTEND=noninteractive",
                "apt-get",
                "purge",
                "-y",
                "-qq",
            ];
            args.extend(installed);
            let _ = ctx.run("env", &args);
        }
        if !ctx.dry_run {
            let _ = std::fs::remove_file(ctx.path(MARKER));
        }
        remove_stale_docker_socket(ctx);
        util::daemon_reload(ctx)?;
        Ok(())
    }
}

/// An engine that is on the machine and that FirstBoot did not put there.
fn foreign_engine(ctx: &Ctx) -> Option<String> {
    if util::unit_active(ctx, "docker.service") || util::unit_active(ctx, "podman.socket") {
        return Some("A container engine (Docker or Podman) is running and".into());
    }
    if util::pkg_installed(ctx, "docker-ce") || util::pkg_installed(ctx, "docker.io") {
        return Some("Docker is installed and".into());
    }
    None
}

fn kiri_installed_version(ctx: &Ctx) -> Option<String> {
    dpkg_version(ctx, "kiri-lite")
}

fn install_kiri(ctx: &mut Ctx, arch: Arch) -> Result<()> {
    let pinned = KIRI_LITE
        .pinned(arch)
        .ok_or_else(|| anyhow!("no kiri-lite package is pinned for {arch}"))?;
    if kiri_installed_version(ctx).as_deref() != Some(KIRI_LITE.version) {
        let deb = util::download_verified(ctx, &pinned)?;
        ctx.run_ok("dpkg", &["-i", &deb.to_string_lossy()])
            .context("installing the kiri-lite package")?;
    }
    install_cli_and_compose(ctx, arch)?;
    if let Some(user) = ctx.answers.admin_user.clone() {
        if ctx
            .query("id", &["-u", &user])
            .map(|o| o.ok())
            .unwrap_or(false)
        {
            ctx.run_ok("usermod", &["-aG", "kiri", &user])?;
        }
    }
    remove_stale_docker_socket(ctx);
    util::create_dir_mode(&ctx.path("/etc/docker"), 0o755)?;
    let config_changed =
        ctx.write_file(DAEMON_JSON, &render_daemon_json(Engine::Kiri, false), 0o644)?;
    util::daemon_reload(ctx)?;
    util::enable_now(
        ctx,
        Engine::Kiri.unit(),
        config_changed && util::unit_active(ctx, Engine::Kiri.unit()),
    )?;
    if !util::wait_until(30, || {
        ctx.path("/run/kiri/docker.sock").exists() && docker_ok(ctx)
    }) {
        let log = cmd_out(
            ctx,
            "journalctl",
            &["-u", "kiri.service", "-n", "5", "--no-pager", "-o", "cat"],
        );
        return Err(anyhow!(
            "the Kiri engine does not answer on /run/kiri/docker.sock: {log}"
        ));
    }
    // Kiri's routers for container names take 127.0.0.1:80 and :443; nginx needs them (step 12).
    let domains = cmd_out(ctx, "kiri", &["domains"]);
    if !domains.contains(&KIRI_HTTP_PORT.to_string())
        || !domains.contains(&KIRI_HTTPS_PORT.to_string())
    {
        ctx.run_ok(
            "kiri",
            &[
                "domains",
                "set",
                "--http",
                &KIRI_HTTP_PORT.to_string(),
                "--https",
                &KIRI_HTTPS_PORT.to_string(),
            ],
        )?;
    }
    Ok(())
}

fn install_cli_and_compose(ctx: &mut Ctx, arch: Arch) -> Result<()> {
    let cli: Pinned = DOCKER_CLI
        .pinned(arch)
        .ok_or_else(|| anyhow!("no Docker CLI is pinned for {arch}"))?;
    let compose: Pinned = DOCKER_COMPOSE
        .pinned(arch)
        .ok_or_else(|| anyhow!("no Compose is pinned for {arch}"))?;
    let archive = util::download_verified(ctx, &cli)?;
    let dir = format!(
        "/var/cache/firstboot/downloads/docker-cli-{}",
        DOCKER_CLI.version
    );
    util::create_dir_mode(&ctx.path(&dir), 0o700)?;
    ctx.run_ok(
        "tar",
        &[
            "-xzf",
            &archive.to_string_lossy(),
            "-C",
            &ctx.path(&dir).to_string_lossy(),
            "--strip-components=1",
            "docker/docker",
        ],
    )?;
    util::install_binary(ctx, &ctx.path(&format!("{dir}/docker")), CLI_BIN, 0o755)?;
    let plugin = util::download_verified(ctx, &compose)?;
    util::install_binary(ctx, &plugin, COMPOSE_BIN, 0o755)?;
    Ok(())
}

/// `/run/docker.sock` that a removed Docker left behind (a plain socket nobody listens on). Kiri only links that path
/// to its own socket when nothing is there, so the `docker` command would find a dead socket.
fn remove_stale_docker_socket(ctx: &mut Ctx) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let p = ctx.path("/run/docker.sock");
        let is_socket = std::fs::symlink_metadata(&p)
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false);
        if is_socket
            && !util::unit_active(ctx, "docker.socket")
            && !util::unit_active(ctx, "docker.service")
            && !ctx.dry_run
        {
            let _ = std::fs::remove_file(&p);
        }
    }
    #[cfg(not(unix))]
    let _ = ctx;
}

fn remove_kiri(ctx: &mut Ctx) {
    util::stop_disable(ctx, Engine::Kiri.unit());
    if kiri_installed_version(ctx).is_some() {
        let _ = ctx.run("dpkg", &["-P", "kiri-lite"]);
    }
    for f in [CLI_BIN, COMPOSE_BIN] {
        let _ = ctx.restore_file(f);
    }
    let _ = ctx.run("rm", &["-rf", "/var/lib/kiri-daemon", "/var/lib/kiri"]);
}

fn install_docker_ce(ctx: &mut Ctx, arch: Arch) -> Result<()> {
    let (distro, codename) = docker_repo_target(&sys::os_release(&ctx.root)).ok_or_else(|| {
        anyhow!("Docker's apt repository supports Debian and Ubuntu only (see /etc/os-release)")
    })?;
    let key_url = components::DOCKER_APT_KEY_URL.replace("{distro}", &distro);
    let key = Pinned {
        url: key_url,
        sha256: components::DOCKER_APT_KEY_SHA256,
        file_name: format!("docker-{distro}.gpg.asc"),
    };
    let key_file = util::download_verified(ctx, &key)?;
    util::install_binary(ctx, &key_file, DOCKER_KEY, 0o644)?;
    let source_changed = ctx.write_file(
        DOCKER_SOURCE,
        &render_docker_source(arch, &distro, &codename),
        0o644,
    )?;
    util::create_dir_mode(&ctx.path("/etc/docker"), 0o755)?;
    // Written before the packages, so the engine's first start already uses it.
    let config_changed = ctx.write_file(
        DAEMON_JSON,
        &render_daemon_json(Engine::DockerCe, classic_storage(ctx)),
        0o644,
    )?;
    // The CLI and Compose of the Kiri path are replaced by the packages' own.
    for f in [CLI_BIN, COMPOSE_BIN] {
        ctx.restore_file(f)?;
    }
    let missing = DOCKER_PACKAGES.iter().any(|p| !util::pkg_installed(ctx, p));
    if missing {
        if source_changed || !ctx.path("/var/lib/apt/lists").exists() {
            ctx.run_ok(
                "env",
                &["DEBIAN_FRONTEND=noninteractive", "apt-get", "update", "-qq"],
            )?;
        }
        let mut args = vec![
            "DEBIAN_FRONTEND=noninteractive",
            "apt-get",
            "install",
            "-y",
            "-qq",
            "--no-install-recommends",
        ];
        args.extend(DOCKER_PACKAGES.iter().copied());
        ctx.run_ok("env", &args)
            .context("installing Docker Engine from Docker's apt repository")?;
    }
    if let Some(user) = ctx.answers.admin_user.clone() {
        if ctx
            .query("id", &["-u", &user])
            .map(|o| o.ok())
            .unwrap_or(false)
        {
            ctx.run_ok("usermod", &["-aG", "docker", &user])?;
        }
    }
    util::daemon_reload(ctx)?;
    util::enable_now(
        ctx,
        Engine::DockerCe.unit(),
        config_changed && util::unit_active(ctx, Engine::DockerCe.unit()),
    )?;
    if !util::wait_until(60, || docker_ok(ctx)) {
        let log = cmd_out(
            ctx,
            "journalctl",
            &["-u", "docker.service", "-n", "5", "--no-pager", "-o", "cat"],
        );
        return Err(anyhow!("Docker Engine does not answer: {log}"));
    }
    Ok(())
}

/// Runs a container and a Compose stack on the engine that is running and says honestly what worked.
fn conformance(ctx: &mut Ctx) -> Vec<Check> {
    let mut checks = Vec::new();
    let info = ctx.query("docker", &["info", "--format", "{{.ServerVersion}}"]);
    match info {
        Ok(o) if o.ok() => checks.push(Check::new(
            "engine answers",
            true,
            format!("version {}", o.stdout.trim()),
        )),
        Ok(o) => {
            return vec![Check::new(
                "engine answers",
                false,
                o.stderr.trim().to_string(),
            )]
        }
        Err(e) => return vec![Check::new("engine answers", false, format!("{e:#}"))],
    }

    match ctx.run("docker", &["run", "--rm", components::IMAGE_HELLO]) {
        Ok(o) if o.ok() && o.stdout.contains("Hello from Docker!") => checks.push(Check::new(
            "run a container",
            true,
            "hello-world ran and exited 0",
        )),
        Ok(o) => checks.push(Check::new(
            "run a container",
            false,
            first_line(&format!("{}{}", o.stderr, o.stdout)),
        )),
        Err(e) => checks.push(Check::new("run a container", false, format!("{e:#}"))),
    }

    let wrote = ctx.write_file(COMPOSE_FILE, &render_conformance_compose(), 0o600);
    let file = ctx.path(COMPOSE_FILE).to_string_lossy().into_owned();
    match wrote {
        Err(e) => checks.push(Check::new("compose stack", false, format!("{e:#}"))),
        Ok(_) => {
            let up = ctx.run(
                "docker",
                &[
                    "compose",
                    "-f",
                    &file,
                    "-p",
                    COMPOSE_PROJECT,
                    "up",
                    "--abort-on-container-exit",
                    "--exit-code-from",
                    "client",
                ],
            );
            match up {
                Ok(o) if o.ok() => checks.push(Check::new(
                    "compose stack",
                    true,
                    "healthcheck, internal network and name resolution work",
                )),
                Ok(o) => checks.push(Check::new(
                    "compose stack",
                    false,
                    first_line(&format!("{}{}", o.stderr, o.stdout)),
                )),
                Err(e) => checks.push(Check::new("compose stack", false, format!("{e:#}"))),
            }
            let web = format!("{COMPOSE_PROJECT}-web-1");
            match ctx.query(
                "docker",
                &["inspect", "--format", "{{json .HostConfig}}", &web],
            ) {
                Ok(o) if o.ok() => checks.extend(host_config_checks(&o.stdout)),
                Ok(o) => checks.push(Check::new("limits applied", false, first_line(&o.stderr))),
                Err(e) => checks.push(Check::new("limits applied", false, format!("{e:#}"))),
            }
            let _ = ctx.run(
                "docker",
                &[
                    "compose",
                    "-f",
                    &file,
                    "-p",
                    COMPOSE_PROJECT,
                    "down",
                    "-v",
                    "--remove-orphans",
                ],
            );
        }
    }
    let _ = ctx.restore_file(COMPOSE_FILE);
    checks.extend(log_checks(ctx));
    checks
}

/// Writes a lot of log lines in a container and measures how much the engine kept: by default, and with options.
fn log_checks(ctx: &mut Ctx) -> Vec<Check> {
    const WRITE_MB: u64 = 60;
    let mut out = Vec::new();
    match log_kept(ctx, "fbconf-log-default", &[], WRITE_MB * 1_000_000) {
        Ok(kept) => out.push(Check::new(
            "log rotation by default",
            kept < WRITE_MB * 1_000_000 * 2 / 3,
            format!(
                "wrote {WRITE_MB} MB, the engine kept {} MB",
                kept / 1_000_000
            ),
        )),
        Err(e) => out.push(Check::new(
            "log rotation by default",
            false,
            format!("{e:#}"),
        )),
    }
    match log_kept(
        ctx,
        "fbconf-log-options",
        &["--log-opt", "max-size=1m", "--log-opt", "max-file=2"],
        8_000_000,
    ) {
        Ok(kept) => out.push(Check::new(
            "log options of a container",
            kept < 3_000_000,
            format!(
                "wrote 8 MB with max-size=1m and max-file=2, the engine kept {:.1} MB",
                kept as f64 / 1e6
            ),
        )),
        Err(e) => out.push(Check::new(
            "log options of a container",
            false,
            format!("{e:#}"),
        )),
    }
    out
}

fn log_kept(ctx: &mut Ctx, name: &str, opts: &[&str], bytes: u64) -> Result<u64> {
    let script = format!("yes 0123456789abcdef0123456789abcdef | head -c {bytes}");
    let mut args = vec!["run", "-d", "--name", name];
    args.extend_from_slice(opts);
    args.extend_from_slice(&[components::IMAGE_BUSYBOX, "sh", "-c", &script]);
    let _ = ctx.run("docker", &["rm", "-f", name]);
    let started = ctx.run("docker", &args)?;
    if !started.ok() {
        return Err(anyhow!("{}", first_line(&started.stderr)));
    }
    let done = util::wait_until(90, || {
        ctx.query(
            "docker",
            &["inspect", "--format", "{{.State.Status}}", name],
        )
        .map(|o| o.stdout.trim() == "exited")
        .unwrap_or(false)
    });
    let logs = ctx.query("docker", &["logs", name]);
    let _ = ctx.run("docker", &["rm", "-f", name]);
    if !done {
        return Err(anyhow!(
            "the log test container did not finish in 90 seconds"
        ));
    }
    let l = logs?;
    Ok((l.stdout.len() + l.stderr.len()) as u64)
}

/// The line of an engine's output that says what went wrong: one that names an error, otherwise the last one that is
/// not a usage hint.
fn first_line(s: &str) -> String {
    let lines: Vec<&str> = s
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("Run '"))
        .collect();
    let pick = lines.iter().find(|l| {
        let l = l.to_ascii_lowercase();
        l.contains("error")
            || l.contains("failed")
            || l.contains("denied")
            || l.contains("not found")
            || l.contains("unable")
    });
    pick.or(lines.last())
        .map(|l| l.chars().take(300).collect())
        .unwrap_or_else(|| "no output".into())
}

fn bench(ctx: &mut Ctx) -> Option<u64> {
    let mut times = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        let ok = ctx
            .run(
                "docker",
                &["run", "--rm", components::IMAGE_BUSYBOX, "true"],
            )
            .map(|o| o.ok())
            .unwrap_or(false);
        if ok {
            times.push(t.elapsed().as_millis() as u64);
        }
    }
    median(times)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn daemon_config_rotates_logs_for_both_engines() {
        for e in [Engine::Kiri, Engine::DockerCe] {
            let v: serde_json::Value = serde_json::from_str(&render_daemon_json(e, false)).unwrap();
            assert_eq!(v["log-opts"]["max-size"], "10m");
            assert_eq!(v["log-opts"]["max-file"], "3");
        }
        let docker: serde_json::Value =
            serde_json::from_str(&render_daemon_json(Engine::DockerCe, false)).unwrap();
        assert!(docker.get("features").is_none());
        let classic: serde_json::Value =
            serde_json::from_str(&render_daemon_json(Engine::DockerCe, true)).unwrap();
        assert_eq!(classic["features"]["containerd-snapshotter"], false);
        assert_eq!(docker["no-new-privileges"], true);
        assert_eq!(docker["userland-proxy"], false);
        assert_eq!(
            docker["ip"], "127.0.0.1",
            "a published port with no host address stays on the loopback"
        );
        let kiri: serde_json::Value =
            serde_json::from_str(&render_daemon_json(Engine::Kiri, true)).unwrap();
        assert!(
            kiri.get("live-restore").is_none() && kiri.get("ip").is_none(),
            "Kiri gets only keys it is known to honour"
        );
    }

    #[test]
    fn the_guard_drops_new_outside_connections_and_keeps_the_rest() {
        let s = render_guard_script();
        assert!(s.contains("-m conntrack --ctstate NEW -m conntrack --ctstate DNAT -j DROP"));
        for keep in [
            "ESTABLISHED,RELATED -j RETURN",
            "-i docker0 -j RETURN",
            "-i br-+ -j RETURN",
            "-i kiri+ -j RETURN",
            "-i wg0 -j RETURN",
            "--ctorigdstport",
        ] {
            assert!(s.contains(keep), "{keep}");
        }
        assert!(
            s.find("--ctorigdstport").unwrap() < s.find("--ctstate DNAT -j DROP").unwrap(),
            "confirmed ports come before the drop"
        );
        assert!(
            s.contains("-L DOCKER-USER >/dev/null 2>&1 || continue"),
            "no chain, nothing to do"
        );
        assert!(
            s.contains("-C DOCKER-USER -j FIRSTBOOT-GUARD") && s.contains("-I DOCKER-USER 1"),
            "the jump is added once, first"
        );
        assert!(s.starts_with("#!/bin/sh\n"));
        assert!(
            s.contains("= remove ]") && s.contains("-D DOCKER-USER -j FIRSTBOOT-GUARD"),
            "the rules can be taken out again"
        );
    }

    #[test]
    fn the_guard_unit_follows_the_engine() {
        let u = render_guard_unit(Engine::DockerCe);
        assert!(
            u.contains("After=docker.service")
                && u.contains("PartOf=docker.service")
                && u.contains("WantedBy=docker.service")
        );
        assert!(render_guard_unit(Engine::Kiri).contains("PartOf=kiri.service"));
        assert!(u.contains("ExecStop=/usr/local/lib/firstboot/docker-user-guard remove"));
    }

    #[test]
    fn the_compose_stack_uses_pinned_images_and_the_features_that_matter() {
        let c = render_conformance_compose();
        assert!(
            c.matches("@sha256:").count() == 2,
            "images are pinned by digest"
        );
        for needle in [
            "healthcheck:",
            "internal: true",
            "mem_limit: 64m",
            "pids_limit: 64",
            "read_only: true",
            "no-new-privileges",
            "unless-stopped",
            "service_healthy",
        ] {
            assert!(c.contains(needle), "{needle}");
        }
    }

    #[test]
    fn docker_repository_line() {
        assert_eq!(
            render_docker_source(Arch::X86_64, "ubuntu", "noble"),
            "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu noble stable\n"
        );
        let os: HashMap<String, String> = [
            ("ID", "ubuntu"),
            ("VERSION_CODENAME", "noble"),
            ("UBUNTU_CODENAME", "noble"),
        ]
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .into();
        assert_eq!(
            docker_repo_target(&os),
            Some(("ubuntu".into(), "noble".into()))
        );
        let mint: HashMap<String, String> = [
            ("ID", "linuxmint"),
            ("ID_LIKE", "ubuntu debian"),
            ("VERSION_CODENAME", "wilma"),
            ("UBUNTU_CODENAME", "noble"),
        ]
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .into();
        assert_eq!(
            docker_repo_target(&mint),
            Some(("ubuntu".into(), "noble".into()))
        );
        let deb: HashMap<String, String> = [("ID", "debian"), ("VERSION_CODENAME", "bookworm")]
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .into();
        assert_eq!(
            docker_repo_target(&deb),
            Some(("debian".into(), "bookworm".into()))
        );
        let fedora: HashMap<String, String> = [("ID", "fedora")]
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .into();
        assert_eq!(docker_repo_target(&fedora), None);
    }

    #[test]
    fn inspect_output_is_judged_honestly() {
        let good = r#"{"Memory":67108864,"PidsLimit":64,"ReadonlyRootfs":true,"SecurityOpt":["no-new-privileges:true"],"RestartPolicy":{"Name":"unless-stopped"},"LogConfig":{"Type":"json-file","Config":{"max-size":"10m","max-file":"3"}}}"#;
        assert!(all_ok(&host_config_checks(good)));
        let bad = good
            .replace("67108864", "0")
            .replace("unless-stopped", "no");
        let checks = host_config_checks(&bad);
        assert!(!all_ok(&checks));
        let s = summary(&checks);
        assert!(
            s.contains("memory and pid limits") && s.contains("restart policy"),
            "{s}"
        );
        assert!(!all_ok(&host_config_checks("not json")));
        assert!(!all_ok(&[]), "no checks never counts as passing");
    }

    #[test]
    fn report_has_no_secret_and_round_trips() {
        let r = Report {
            engine: Engine::DockerCe,
            engine_version: "29.10.1".into(),
            compose_version: "5.8.0".into(),
            docker_cli_version: "29.10.1".into(),
            fallback_reason: Some("Kiri did not pass".into()),
            conformance: vec![Check::new("run a container", true, "ok")],
            run_ms_median: Some(180),
            at: 1,
        };
        let text = serde_json::to_string(&r).unwrap();
        assert!(text.contains("\"engine\":\"docker-ce\""));
        assert_eq!(serde_json::from_str::<Report>(&text).unwrap(), r);
    }

    #[test]
    fn check_is_false_on_an_empty_machine() {
        let dir = tempfile::tempdir().unwrap();
        let mut ctx = Ctx::new(dir.path(), firstboot_core::Ui::plain());
        assert!(Runtime.check(&mut ctx).unwrap().is_none());
    }

    #[test]
    fn a_report_with_the_same_outcome_is_kept() {
        let a = Report {
            engine: Engine::Kiri,
            engine_version: "0.3.0".into(),
            compose_version: "5.8.0".into(),
            docker_cli_version: "29.10.1".into(),
            fallback_reason: None,
            conformance: vec![Check::new("run a container", true, "took 200 ms")],
            run_ms_median: Some(200),
            at: 1,
        };
        let mut b = a.clone();
        b.at = 99;
        b.run_ms_median = Some(250);
        b.conformance[0].detail = "took 250 ms".into();
        assert!(same_outcome(&a, &b));
        b.conformance[0].ok = false;
        assert!(!same_outcome(&a, &b));
    }

    #[test]
    fn median_works() {
        assert_eq!(median(vec![5, 1, 3]), Some(3));
        assert_eq!(median(vec![]), None);
    }
}
