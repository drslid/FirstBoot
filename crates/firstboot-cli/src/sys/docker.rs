//! The container engine: which CLI to call (Kiri's Docker-compatible socket, or Docker), and parsers of its output.

use serde_json::Value;

use crate::cx::Cx;
use crate::sys::Cmd;

#[derive(Clone, Debug)]
pub struct Runtime {
    /// `kiri` when Kiri's socket is there, else `docker`.
    pub engine: &'static str,
    pub prog: String,
    pub env: Vec<(String, String)>,
}

impl Runtime {
    pub fn cmd(&self) -> Cmd {
        Cmd::new(&self.prog).envs(&self.env)
    }

    /// `docker compose -p fb-<name> -f <stack.yml> ...`, run from the stack directory.
    pub fn compose(&self, name: &str, stack_dir: &std::path::Path, args: &[&str]) -> Cmd {
        self.cmd()
            .args(["compose", "-p", &project(name), "-f"])
            .arg(&stack_dir.join("stack.yml").to_string_lossy())
            .args(args)
            .cwd(stack_dir)
    }
}

pub fn project(name: &str) -> String {
    format!("fb-{name}")
}

/// Kiri speaks the Docker Engine API on `/run/kiri/docker.sock`; the `docker` CLI and Compose work against it.
pub fn detect(cx: &Cx) -> Option<Runtime> {
    let kiri_socket = cx.path("/run/kiri/docker.sock").exists();
    let mut env = Vec::new();
    if kiri_socket {
        env.push((
            "DOCKER_HOST".to_string(),
            "unix:///run/kiri/docker.sock".to_string(),
        ));
    }
    if cx.sys.which("docker") {
        return Some(Runtime {
            engine: if kiri_socket { "kiri" } else { "docker" },
            prog: "docker".into(),
            env,
        });
    }
    if cx.sys.which("kiri") {
        return Some(Runtime {
            engine: "kiri",
            prog: "kiri".into(),
            env,
        });
    }
    None
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub container: String,
    pub host_ip: String,
    pub host_port: u16,
    pub container_port: u16,
    pub proto: String,
}

/// `0.0.0.0:8080->80/tcp, [::]:8080->80/tcp, 127.0.0.1:3001->3001/tcp, 9000/tcp` (the Ports column of `docker ps`).
pub fn parse_ports(container: &str, field: &str) -> Vec<Published> {
    let mut out = Vec::new();
    for item in field.split(", ") {
        let Some((host, cont)) = item.split_once("->") else {
            continue;
        };
        let Some((cport, proto)) = cont.split_once('/') else {
            continue;
        };
        let Some((ip, hport)) = host.rsplit_once(':') else {
            continue;
        };
        let ip = ip.trim_start_matches('[').trim_end_matches(']');
        let range = |s: &str| -> Option<(u16, u16)> {
            match s.split_once('-') {
                Some((a, b)) => Some((a.parse().ok()?, b.parse().ok()?)),
                None => s.parse().ok().map(|p| (p, p)),
            }
        };
        let (Some((h0, h1)), Some((c0, _))) = (range(hport), range(cport)) else {
            continue;
        };
        for i in 0..=(h1.saturating_sub(h0)).min(256) {
            out.push(Published {
                container: container.into(),
                host_ip: ip.into(),
                host_port: h0 + i,
                container_port: c0 + i,
                proto: proto.into(),
            });
        }
    }
    out
}

/// Published ports of every running container. Err when the engine does not answer.
pub fn published(cx: &Cx, rt: &Runtime) -> Result<Vec<Published>, String> {
    let out = cx
        .query(rt.cmd().args(["ps", "--format", "{{.Names}}\t{{.Ports}}"]))
        .ok_or("container engine not installed")?;
    if !out.ok() {
        return Err(out.reason());
    }
    Ok(out
        .stdout
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .flat_map(|(n, p)| parse_ports(n, p))
        .collect())
}

#[derive(Clone, Debug, Default)]
pub struct Container {
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub service: String,
    pub project: String,
}

/// `docker ps -a --format '{{json .}}'`, with the compose labels.
pub fn parse_ps(text: &str) -> Vec<Container> {
    text.lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .map(|v| {
            let label = |k: &str| {
                v["Labels"]
                    .as_str()
                    .unwrap_or("")
                    .split(',')
                    .find_map(|p| p.strip_prefix(&format!("{k}=")))
                    .unwrap_or("")
                    .to_string()
            };
            Container {
                name: v["Names"].as_str().unwrap_or("").into(),
                image: v["Image"].as_str().unwrap_or("").into(),
                state: v["State"].as_str().unwrap_or("").into(),
                status: v["Status"].as_str().unwrap_or("").into(),
                service: label("com.docker.compose.service"),
                project: label("com.docker.compose.project"),
            }
        })
        .collect()
}

/// The containers of one stack.
pub fn stack_containers(cx: &Cx, rt: &Runtime, name: &str) -> Vec<Container> {
    let filter = format!("label=com.docker.compose.project={}", project(name));
    let Some(out) =
        cx.query(
            rt.cmd()
                .args(["ps", "-a", "--filter", &filter, "--format", "{{json .}}"]),
        )
    else {
        return vec![];
    };
    parse_ps(&out.stdout)
}

/// Whatever is wrong with one container, from `docker inspect` (the first object of the array).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inspect {
    pub privileged: bool,
    pub host_network: bool,
    pub socket_mount: bool,
    pub root_mount: bool,
    pub memory_limit: u64,
    pub image: String,
    pub image_id: String,
    pub running: bool,
    pub health: String,
}

pub fn parse_inspect(text: &str) -> Option<Inspect> {
    parse_inspect_all(text).into_iter().next().map(|(_, i)| i)
}

/// Every object of a `docker inspect` array, with the container name.
pub fn parse_inspect_all(text: &str) -> Vec<(String, Inspect)> {
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return vec![];
    };
    v.as_array()
        .map(|a| a.iter().map(inspect_one).collect())
        .unwrap_or_default()
}

fn inspect_one(o: &Value) -> (String, Inspect) {
    let host = &o["HostConfig"];
    let mounts = o["Mounts"].as_array().cloned().unwrap_or_default();
    let src = |m: &Value| m["Source"].as_str().unwrap_or("").to_string();
    let name = o["Name"]
        .as_str()
        .unwrap_or("")
        .trim_start_matches('/')
        .to_string();
    (
        name,
        Inspect {
            privileged: host["Privileged"].as_bool().unwrap_or(false),
            host_network: host["NetworkMode"].as_str() == Some("host"),
            socket_mount: mounts
                .iter()
                .any(|m| src(m).ends_with("docker.sock") || src(m).ends_with("kiri/docker.sock")),
            root_mount: mounts.iter().any(|m| src(m) == "/"),
            memory_limit: host["Memory"].as_u64().unwrap_or(0),
            image: o["Config"]["Image"].as_str().unwrap_or("").into(),
            image_id: o["Image"].as_str().unwrap_or("").into(),
            running: o["State"]["Running"].as_bool().unwrap_or(false),
            health: o["State"]["Health"]["Status"].as_str().unwrap_or("").into(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_column() {
        let p = parse_ports(
            "web",
            "0.0.0.0:8080->80/tcp, [::]:8080->80/tcp, 127.0.0.1:3001->3001/tcp, 9000/tcp",
        );
        assert_eq!(p.len(), 3);
        assert_eq!(
            (p[0].host_ip.as_str(), p[0].host_port, p[0].container_port),
            ("0.0.0.0", 8080, 80)
        );
        assert_eq!(p[1].host_ip, "::");
        assert_eq!(p[2].host_ip, "127.0.0.1");
        let r = parse_ports("g", "0.0.0.0:8000-8002->8000-8002/udp");
        assert_eq!(r.len(), 3);
        assert_eq!(r[2].host_port, 8002);
    }

    #[test]
    fn ps_lines_carry_the_compose_labels() {
        let l = r#"{"Names":"fb-kuma-app-1","Image":"x:1","State":"running","Status":"Up 2 minutes (healthy)","Labels":"a=b,com.docker.compose.project=fb-kuma,com.docker.compose.service=app"}"#;
        let c = parse_ps(l);
        assert_eq!(
            (
                c[0].project.as_str(),
                c[0].service.as_str(),
                c[0].state.as_str()
            ),
            ("fb-kuma", "app", "running")
        );
    }

    #[test]
    fn inspect_flags_the_risky_options() {
        let j = r#"[{"Image":"sha256:abc","Config":{"Image":"x:latest"},"State":{"Running":true,"Health":{"Status":"healthy"}},
            "HostConfig":{"Privileged":true,"NetworkMode":"host","Memory":0},"Mounts":[{"Source":"/var/run/docker.sock"}]}]"#;
        let i = parse_inspect(j).unwrap();
        assert!(i.privileged && i.host_network && i.socket_mount && i.running);
        assert_eq!(i.memory_limit, 0);
        assert_eq!(i.health, "healthy");
    }
}
