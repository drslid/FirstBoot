//! What a Compose file may ask for. This is an allowlist: a key that is not listed is refused, because a Compose file
//! runs as root through `docker compose` and the list of ways to reach the host from it is long and grows with every
//! release. Everything here is lexical and has no access to the disk; `host_paths` gives the paths a caller may check
//! further (symbolic links).

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use crate::stack::{parse_port_entry, Finding, Level};

fn refuse(id: &'static str, text: impl Into<String>) -> Finding {
    Finding {
        level: Level::Refuse,
        id,
        text: text.into(),
    }
}

/// Keys of a service that are read. Anything else is refused, `x-` extensions excepted (Compose ignores them).
const SERVICE_KEYS: &[&str] = &[
    "image",
    "build",
    "command",
    "entrypoint",
    "environment",
    "env_file",
    "ports",
    "expose",
    "volumes",
    "depends_on",
    "restart",
    "healthcheck",
    "working_dir",
    "user",
    "labels",
    "networks",
    "network_mode",
    "deploy",
    "mem_limit",
    "memswap_limit",
    "mem_reservation",
    "cpus",
    "cpu_shares",
    "cpu_period",
    "cpu_quota",
    "pids_limit",
    "tmpfs",
    "read_only",
    "init",
    "stop_grace_period",
    "stop_signal",
    "hostname",
    "secrets",
    "configs",
    "cap_add",
    "cap_drop",
    "security_opt",
    "privileged",
    "pid",
    "ipc",
    "uts",
    "cgroup",
    "userns_mode",
    "links",
    "logging",
    "ulimits",
    "shm_size",
    "tty",
    "stdin_open",
    "platform",
    "pull_policy",
    "profiles",
    "scale",
];

/// Keys that are refused with a reason of their own.
const RISKY_KEYS: &[(&str, &str)] = &[
    (
        "devices",
        "gives the container access to devices of the host",
    ),
    (
        "device_cgroup_rules",
        "opens devices of the host to the container",
    ),
    ("extends", "pulls in a service that this check cannot read"),
    ("volumes_from", "shares the mounts of another container"),
    ("external_links", "reaches containers of other apps"),
    (
        "cgroup_parent",
        "puts the container in a cgroup of the host",
    ),
    ("group_add", "adds groups of the host to the container"),
    ("sysctls", "changes kernel settings"),
    ("storage_opt", "changes the storage driver"),
    ("runtime", "chooses another container runtime"),
    (
        "container_name",
        "a fixed container name can clash with another app",
    ),
    ("extra_hosts", "changes how the container resolves names"),
    ("dns", "changes how the container resolves names"),
    ("mac_address", "sets a hardware address"),
    ("oom_score_adj", "changes the out-of-memory ranking"),
    ("post_start", "runs commands outside the checked fields"),
    ("pre_stop", "runs commands outside the checked fields"),
    ("develop", "is for development hosts"),
    ("credential_spec", "is for Windows hosts"),
];

const TOP_KEYS: &[&str] = &[
    "services", "volumes", "networks", "secrets", "configs", "version",
];

const BUILD_KEYS: &[&str] = &["context", "dockerfile", "args", "target", "labels"];
const MOUNT_MODES: &[&str] = &[
    "ro",
    "rw",
    "z",
    "Z",
    "nocopy",
    "cached",
    "delegated",
    "consistent",
    "private",
    "rprivate",
    "slave",
    "rslave",
];
/// The only capability a stack may add: binding ports under 1024.
const SAFE_CAPS: &[&str] = &["NET_BIND_SERVICE"];

/// Anything that is not clearly "no" is "yes": `"true"`, `"yes"`, `1` and `${SOMETHING}` all count.
pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !matches!(
            s.trim().to_ascii_lowercase().as_str(),
            "" | "false" | "no" | "off" | "n" | "0"
        ),
        _ => true,
    }
}

/// `CAP_sys_admin`, `sys_admin` and `SYS_ADMIN` are the same capability.
pub fn cap_name(s: &str) -> String {
    let u = s.trim().to_ascii_uppercase();
    u.strip_prefix("CAP_").unwrap_or(&u).to_string()
}

/// A host path of a stack, made absolute without touching the disk: `Ok` when it stays in the stack folder.
/// `..`, `~` and variables are refused instead of resolved, so that nothing depends on how they would be expanded.
pub fn inside_stack(path: &str, stack_dir: &str) -> Result<String, &'static str> {
    if path.is_empty() {
        return Err("an empty path");
    }
    if path.contains('$') {
        return Err("a variable in a path");
    }
    if path.starts_with('~') {
        return Err("a path in a home folder");
    }
    let base = stack_dir.trim_end_matches('/');
    let abs = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("{base}/{path}")
    };
    if abs.split('/').any(|c| c == "..") {
        return Err("a path with `..`");
    }
    let abs = format!(
        "/{}",
        abs.split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .collect::<Vec<_>>()
            .join("/")
    );
    if abs == base || abs.starts_with(&format!("{base}/")) {
        Ok(abs)
    } else {
        Err("a path outside the stack folder")
    }
}

/// The names compose and FirstBoot use as folder names under `./data/`.
pub fn valid_volume_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.contains("..")
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
}

enum Vol {
    Bind(String),
    Named(String),
    Plain,
    Bad(String),
}

fn parse_volume(v: &Value) -> Vol {
    match v {
        Value::String(s) => {
            let parts: Vec<&str> = s.splitn(3, ':').collect();
            if parts.len() == 1 {
                return if parts[0].is_empty() {
                    Vol::Bad("an empty volume".into())
                } else {
                    Vol::Plain
                };
            }
            if let Some(mode) = parts.get(2) {
                if let Some(bad) = mode
                    .split(',')
                    .find(|m| !MOUNT_MODES.contains(m))
                    .filter(|_| !mode.is_empty())
                {
                    return Vol::Bad(format!("the mount option `{bad}`"));
                }
            }
            let src = parts[0];
            if src.is_empty() {
                Vol::Bad("a mount without a source".into())
            } else if src.starts_with(['/', '.', '~']) {
                Vol::Bind(src.into())
            } else {
                Vol::Named(src.into())
            }
        }
        Value::Object(o) => {
            for (k, allowed) in [
                ("bind", &["create_host_path", "selinux"][..]),
                ("volume", &["nocopy", "subpath"]),
                ("tmpfs", &["size", "mode"]),
            ] {
                if let Some(sub) = o.get(k).and_then(Value::as_object) {
                    if let Some(bad) = sub.keys().find(|s| !allowed.contains(&s.as_str())) {
                        return Vol::Bad(format!("`{k}.{bad}` in a mount"));
                    }
                }
            }
            if let Some(bad) = o.keys().find(|k| {
                ![
                    "type",
                    "source",
                    "target",
                    "read_only",
                    "consistency",
                    "bind",
                    "volume",
                    "tmpfs",
                ]
                .contains(&k.as_str())
            }) {
                return Vol::Bad(format!("`{bad}` in a mount"));
            }
            let src = o.get("source").and_then(Value::as_str);
            match (o.get("type").and_then(Value::as_str), src) {
                (Some("bind"), Some(s)) => Vol::Bind(s.into()),
                (Some("bind"), None) => Vol::Bad("a bind mount without a source".into()),
                (Some("volume"), Some(s)) => Vol::Named(s.into()),
                (Some("volume"), None) | (Some("tmpfs"), _) => Vol::Plain,
                (t, _) => Vol::Bad(format!("the mount type `{}`", t.unwrap_or("?"))),
            }
        }
        _ => Vol::Bad("a volume that is neither text nor a mapping".into()),
    }
}

fn strings(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a
            .iter()
            .filter_map(|e| match e {
                Value::String(s) => Some(s.clone()),
                Value::Object(o) => o.get("path").and_then(Value::as_str).map(String::from),
                _ => None,
            })
            .collect(),
        _ => vec![],
    }
}

fn build_context(svc: &Value) -> Option<String> {
    match &svc["build"] {
        Value::String(s) => Some(s.clone()),
        Value::Object(o) => o.get("context").and_then(Value::as_str).map(String::from),
        _ => None,
    }
}

/// Every host path the stack reads or mounts, made absolute, for the ones that stay inside `stack_dir`. A caller that
/// can see the disk resolves them and checks that no symbolic link leads out.
pub fn host_paths(doc: &Value, stack_dir: &str) -> Vec<String> {
    let mut raw: Vec<String> = Vec::new();
    for svc in doc["services"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(_, v)| v)
    {
        for v in svc["volumes"].as_array().into_iter().flatten() {
            if let Vol::Bind(s) = parse_volume(v) {
                raw.push(s);
            }
        }
        raw.extend(strings(&svc["env_file"]));
        raw.extend(build_context(svc));
    }
    for kind in ["secrets", "configs"] {
        for (_, e) in doc[kind].as_object().into_iter().flatten() {
            raw.extend(e["file"].as_str().map(String::from));
        }
    }
    raw.iter()
        .filter_map(|p| inside_stack(p, stack_dir).ok())
        .collect()
}

fn only_keys(o: &Map<String, Value>, allowed: &[&str]) -> Option<String> {
    o.keys()
        .find(|k| !allowed.contains(&k.as_str()) && !k.starts_with("x-"))
        .cloned()
}

fn check_path(
    out: &mut Vec<Finding>,
    who: &str,
    what: &str,
    path: &str,
    stack_dir: &str,
    id: &'static str,
) {
    if let Err(why) = inside_stack(path, stack_dir) {
        out.push(refuse(
            id,
            format!("{who}: {what} `{path}` is {why}; it must stay under {stack_dir}"),
        ));
    }
}

fn check_service(
    out: &mut Vec<Finding>,
    name: &str,
    svc: &Value,
    stack_dir: &str,
    service_names: &BTreeSet<&str>,
) {
    let Some(s) = svc.as_object() else {
        out.push(refuse(
            "service-shape",
            format!("{name}: a service is a mapping"),
        ));
        return;
    };
    for key in s.keys() {
        if key.starts_with("x-") || SERVICE_KEYS.contains(&key.as_str()) {
            continue;
        }
        match RISKY_KEYS.iter().find(|(k, _)| k == key) {
            Some((_, why)) => out.push(refuse(
                "risky-key",
                format!("{name}: `{key}` {why}, and is not allowed in a FirstBoot stack"),
            )),
            None => out.push(refuse(
                "unknown-key",
                format!("{name}: `{key}` is not a key a FirstBoot stack may use"),
            )),
        }
    }
    if s.get("privileged").is_some_and(truthy) {
        out.push(refuse(
            "privileged",
            format!("{name}: `privileged` gives the container the whole machine"),
        ));
    }
    let same_project = |v: &str| {
        v.strip_prefix("service:")
            .is_some_and(|n| service_names.contains(n))
    };
    for (key, plain) in [
        ("network_mode", &["none", "bridge"][..]),
        ("ipc", &["none", "private", "shareable"]),
        ("pid", &[]),
    ] {
        let Some(v) = s.get(key) else { continue };
        let ok = v
            .as_str()
            .is_some_and(|t| plain.contains(&t) || same_project(t));
        if !ok && !v.is_null() {
            out.push(refuse(
                "host-namespace",
                format!(
                    "{name}: `{key}: {}` shares a namespace with the host or with something that is not this app",
                    v.as_str().unwrap_or("?")
                ),
            ));
        }
    }
    for key in ["uts", "userns_mode"] {
        if s.get(key).is_some_and(|v| !v.is_null()) {
            out.push(refuse(
                "host-namespace",
                format!("{name}: `{key}` shares the host's {key}"),
            ));
        }
    }
    if s.get("cgroup")
        .is_some_and(|v| !v.is_null() && v.as_str() != Some("private"))
    {
        out.push(refuse(
            "host-namespace",
            format!("{name}: `cgroup` shares the host's cgroups"),
        ));
    }
    match s.get("cap_add") {
        None | Some(Value::Null) => {}
        Some(Value::Array(caps)) => {
            for c in caps {
                let shown = c.as_str().unwrap_or("?");
                if !c
                    .as_str()
                    .is_some_and(|c| SAFE_CAPS.contains(&cap_name(c).as_str()))
                {
                    out.push(refuse(
                        "capabilities",
                        format!("{name}: the capability {shown} is added (cap_add); only NET_BIND_SERVICE is allowed"),
                    ));
                }
            }
        }
        Some(_) => out.push(refuse(
            "capabilities",
            format!("{name}: cap_add is a list of capability names"),
        )),
    }
    match s.get("security_opt") {
        None | Some(Value::Null) => {}
        Some(Value::Array(opts)) => {
            for o in opts {
                let t = o.as_str().unwrap_or("");
                if t.to_ascii_lowercase().contains("unconfined") {
                    out.push(refuse(
                        "unconfined",
                        format!("{name}: a security profile is switched off (unconfined)"),
                    ));
                } else if !t.starts_with("no-new-privileges") {
                    out.push(refuse(
                        "security-opt",
                        format!("{name}: the security option `{t}` is not allowed"),
                    ));
                }
            }
        }
        Some(_) => out.push(refuse(
            "security-opt",
            format!("{name}: security_opt is a list"),
        )),
    }
    match s.get("volumes") {
        None | Some(Value::Null) => {}
        Some(Value::Array(vols)) => {
            for v in vols {
                match parse_volume(v) {
                    Vol::Plain => {}
                    Vol::Named(n) => {
                        if !valid_volume_name(&n) {
                            out.push(refuse(
                                "host-mount",
                                format!("{name}: `{n}` is not a volume name"),
                            ));
                        }
                    }
                    Vol::Bad(what) => out.push(refuse(
                        "host-mount",
                        format!("{name}: {what} is not allowed in a mount"),
                    )),
                    Vol::Bind(src) => match inside_stack(&src, stack_dir) {
                        Ok(_) => {}
                        Err(_) if src.ends_with("docker.sock") || src.contains("/run/kiri") => {
                            out.push(refuse(
                                "engine-socket",
                                format!("{name}: mounts the container engine socket (root on this server)"),
                            ))
                        }
                        Err(why) => out.push(refuse(
                            "host-mount",
                            format!("{name}: mounts {src} ({why}): bind mounts must stay under {stack_dir}"),
                        )),
                    },
                }
            }
        }
        Some(_) => out.push(refuse("host-mount", format!("{name}: volumes is a list"))),
    }
    for f in strings(&s.get("env_file").cloned().unwrap_or(Value::Null)) {
        check_path(out, name, "the env_file", &f, stack_dir, "host-file");
    }
    match s.get("build") {
        None | Some(Value::Null) => {}
        Some(b) => {
            if let Some(o) = b.as_object() {
                if let Some(bad) = only_keys(o, BUILD_KEYS) {
                    out.push(refuse(
                        "build-key",
                        format!("{name}: `build.{bad}` is not allowed"),
                    ));
                }
                if let Some(d) = o.get("dockerfile").and_then(Value::as_str) {
                    check_path(out, name, "the Dockerfile", d, stack_dir, "host-file");
                }
            }
            match build_context(svc) {
                Some(c) if c.contains("://") || c.starts_with("git@") => out.push(refuse(
                    "build-key",
                    format!("{name}: the build context `{c}` is a remote address"),
                )),
                Some(c) => check_path(out, name, "the build context", &c, stack_dir, "host-file"),
                None => {}
            }
        }
    }
    if let Some(d) = s.get("deploy").and_then(Value::as_object) {
        if let Some(bad) = only_keys(d, &["resources", "replicas", "restart_policy", "labels"]) {
            out.push(refuse(
                "deploy-key",
                format!("{name}: `deploy.{bad}` is not allowed"),
            ));
        }
        for part in ["limits", "reservations"] {
            if let Some(r) = d
                .get("resources")
                .and_then(|r| r.get(part))
                .and_then(Value::as_object)
            {
                if let Some(bad) = only_keys(r, &["cpus", "memory", "pids"]) {
                    out.push(refuse(
                        "deploy-key",
                        format!("{name}: `deploy.resources.{part}.{bad}` is not allowed"),
                    ));
                }
            }
        }
    }
    if let Some(l) = s.get("logging").and_then(Value::as_object) {
        let driver = l
            .get("driver")
            .and_then(Value::as_str)
            .unwrap_or("json-file");
        if !["json-file", "local", "none"].contains(&driver) {
            out.push(refuse(
                "logging",
                format!("{name}: the logging driver `{driver}` is not allowed"),
            ));
        }
    }
    check_ports(out, name, s.get("ports"));
    if let Some(img) = s.get("image") {
        if !img
            .as_str()
            .is_some_and(|i| !i.contains(char::is_whitespace))
        {
            out.push(refuse(
                "image",
                format!("{name}: the image must be one word"),
            ));
        }
    }
}

fn check_ports(out: &mut Vec<Finding>, name: &str, ports: Option<&Value>) {
    for p in ports.and_then(Value::as_array).into_iter().flatten() {
        if let Some((ip, _, _, _)) = parse_port_entry(p) {
            if !ip.is_empty() && ip.parse::<std::net::IpAddr>().is_err() {
                out.push(refuse(
                    "port-address",
                    format!("{name}: the port address `{ip}` is not an IP address"),
                ));
            }
        }
    }
}

fn check_top(out: &mut Vec<Finding>, doc: &Value, stack_dir: &str) {
    let Some(top) = doc.as_object() else { return };
    for key in top.keys() {
        if key.starts_with("x-") || TOP_KEYS.contains(&key.as_str()) {
            continue;
        }
        let why = match key.as_str() {
            "include" => "includes other files that cannot be checked",
            "name" => "renames the project",
            _ => "is not a key a FirstBoot stack may use",
        };
        out.push(refuse("unknown-key", format!("`{key}` {why}")));
    }
    for (n, v) in top
        .get("volumes")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if !valid_volume_name(n) {
            out.push(refuse(
                "volume-driver",
                format!("the volume name `{n}` is not allowed"),
            ));
        }
        if let Some(o) = v.as_object() {
            if let Some(bad) = only_keys(o, &["driver", "labels"]) {
                out.push(refuse(
                    "volume-driver",
                    format!("the volume {n} sets `{bad}` (a volume can be a bind mount of any folder, an external volume of another app)"),
                ));
            } else if o
                .get("driver")
                .is_some_and(|d| d.as_str().is_some_and(|d| d != "local") || !d.is_string())
            {
                out.push(refuse(
                    "volume-driver",
                    format!("the volume {n} uses a driver other than local"),
                ));
            }
        } else if !v.is_null() {
            out.push(refuse(
                "volume-driver",
                format!("the volume {n} is not a mapping"),
            ));
        }
    }
    for (n, v) in top
        .get("networks")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        if let Some(o) = v.as_object() {
            if let Some(bad) = only_keys(
                o,
                &[
                    "driver",
                    "labels",
                    "internal",
                    "attachable",
                    "enable_ipv6",
                    "ipam",
                ],
            ) {
                out.push(refuse(
                    "network",
                    format!("the network {n} sets `{bad}` (host bridges and the networks of other apps are not allowed)"),
                ));
            } else if o
                .get("driver")
                .is_some_and(|d| d.as_str() != Some("bridge"))
            {
                out.push(refuse(
                    "network",
                    format!("the network {n} uses a driver other than bridge"),
                ));
            }
        } else if !v.is_null() {
            out.push(refuse(
                "network",
                format!("the network {n} is not a mapping"),
            ));
        }
    }
    for kind in ["secrets", "configs"] {
        for (n, v) in top
            .get(kind)
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            let Some(o) = v.as_object() else {
                out.push(refuse(
                    "host-file",
                    format!("the {kind} entry {n} is not a mapping"),
                ));
                continue;
            };
            if let Some(bad) = only_keys(o, &["file", "content", "labels"]) {
                out.push(refuse(
                    "host-file",
                    format!("the {kind} entry {n} sets `{bad}`; only `file` (inside the stack folder) and `content` are allowed"),
                ));
            }
            if let Some(f) = o.get("file") {
                match f.as_str() {
                    Some(f) => check_path(
                        out,
                        &format!("{kind} {n}"),
                        "the file",
                        f,
                        stack_dir,
                        "host-file",
                    ),
                    None => out.push(refuse(
                        "host-file",
                        format!("the {kind} entry {n} has a file that is not text"),
                    )),
                }
            }
        }
    }
}

/// The safety part of the import analysis: what is refused because it reaches the host or other apps.
pub fn check(doc: &Value, stack_dir: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    check_top(&mut out, doc, stack_dir);
    let Some(services) = doc["services"].as_object() else {
        return out;
    };
    let names: BTreeSet<&str> = services.keys().map(String::as_str).collect();
    for (name, svc) in services {
        check_service(&mut out, name, svc, stack_dir, &names);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stack::parse;

    const DIR: &str = "/srv/apps/blog";

    fn ids(yaml: &str) -> Vec<&'static str> {
        check(&parse(yaml).unwrap(), DIR)
            .iter()
            .map(|f| f.id)
            .collect()
    }

    fn svc(extra: &str) -> String {
        format!("services:\n  web:\n    image: x/y:1\n{extra}")
    }

    #[test]
    fn a_plain_stack_passes() {
        let y = "services:\n  web:\n    image: x/y:1\n    environment: {A: b}\n    ports: ['127.0.0.1:8080:80']\n    volumes: ['./data:/d', 'cache:/c:ro', '/srv/apps/blog/data/x:/x']\n    env_file: .env\n    cap_add: [net_bind_service]\n    depends_on: [db]\n    healthcheck: {test: [CMD, true]}\n    x-note: 1\n  db:\n    image: postgres:16\n    deploy: {resources: {limits: {memory: 256m}}}\nvolumes:\n  cache: {}\nx-firstboot: {}\n";
        assert_eq!(ids(y), Vec::<&str>::new());
    }

    #[test]
    fn capabilities_are_matched_without_case_or_prefix() {
        for cap in [
            "sys_admin",
            "CAP_SYS_ADMIN",
            "DAC_READ_SEARCH",
            "SYS_RAWIO",
            "SYS_CHROOT",
            "BPF",
            "ALL",
            "cap_all",
        ] {
            assert_eq!(
                ids(&svc(&format!("    cap_add: [{cap}]\n"))),
                ["capabilities"],
                "{cap}"
            );
        }
        assert!(ids(&svc("    cap_add: [CAP_NET_BIND_SERVICE]\n")).is_empty());
    }

    #[test]
    fn bind_sources_are_resolved_lexically() {
        for src in [
            "/srv/apps/blog/../../..",
            "./../../..",
            "../x",
            "/srv/apps/blog2/data",
            "/srv/apps/blog/data/../../shop",
            "~/x",
            "${HOME}",
            "/",
            "/etc",
            "/var/run/docker.sock",
        ] {
            let found = ids(&svc(&format!("    volumes: ['{src}:/h']\n")));
            assert!(
                found.contains(&"host-mount") || found.contains(&"engine-socket"),
                "{src}: {found:?}"
            );
        }
        assert_eq!(inside_stack("/srv/apps/blog", DIR).unwrap(), DIR);
        assert_eq!(inside_stack(".", DIR).unwrap(), DIR);
        assert_eq!(
            inside_stack("./a//b/./c", DIR).unwrap(),
            "/srv/apps/blog/a/b/c"
        );
        assert!(inside_stack("/srv/apps/blog/data", DIR).is_ok());
        assert!(inside_stack("/srv/apps/blogger", DIR).is_err());
    }

    #[test]
    fn long_syntax_mounts_and_volume_options_are_checked() {
        assert_eq!(
            ids(&svc(
                "    volumes:\n      - {type: bind, source: /, target: /h}\n"
            )),
            ["host-mount"]
        );
        assert_eq!(
            ids(&svc("    volumes:\n      - {type: volume, source: root, target: /h}\nvolumes:\n  root: {driver_opts: {type: none, o: bind, device: /}}\n")),
            ["volume-driver"]
        );
        assert_eq!(
            ids(&svc("    volumes: ['data:/h']\nvolumes:\n  data: {external: true, name: fb-shop_data}\n")),
            ["volume-driver"]
        );
        assert_eq!(
            ids(&svc("    volumes: ['./a:/h:shared']\n")),
            ["host-mount"]
        );
        assert_eq!(
            ids(&svc(
                "    volumes: ['a/../../x:/h']\nvolumes: {'a/../../x': {}}\n"
            )),
            ["volume-driver", "host-mount"]
        );
    }

    #[test]
    fn keys_outside_the_allowlist_are_refused_by_name() {
        for (extra, key) in [
            ("    devices: ['/dev/sda:/dev/sda']\n", "devices"),
            ("    extends: {file: /etc/x.yml, service: a}\n", "extends"),
            ("    volumes_from: [db]\n", "volumes_from"),
            ("    sysctls: {a: 1}\n", "sysctls"),
            ("    something_new: 1\n", "something_new"),
            ("    container_name: panel\n", "container_name"),
        ] {
            let f = check(&parse(&svc(extra)).unwrap(), DIR);
            assert_eq!(f.len(), 1, "{key}");
            assert!(f[0].text.contains(key), "{}", f[0].text);
        }
        assert_eq!(
            ids("include: [/etc/x.yml]\nservices:\n  web:\n    image: x:1\n"),
            ["unknown-key"]
        );
    }

    #[test]
    fn namespaces_and_security_options_accept_no_string_tricks() {
        for extra in [
            "    privileged: true\n",
            "    privileged: 'true'\n",
            "    privileged: 'yes'\n",
            "    privileged: 1\n",
            "    privileged: ${P}\n",
        ] {
            assert_eq!(ids(&svc(extra)), ["privileged"], "{extra}");
        }
        assert!(ids(&svc("    privileged: false\n")).is_empty());
        assert!(ids(&svc("    privileged: 'false'\n")).is_empty());
        for extra in [
            "    network_mode: host\n",
            "    network_mode: HOST\n",
            "    network_mode: 'container:other'\n",
            "    pid: host\n",
            "    ipc: host\n",
            "    uts: host\n",
            "    cgroup: host\n",
            "    userns_mode: host\n",
        ] {
            assert_eq!(ids(&svc(extra)), ["host-namespace"], "{extra}");
        }
        assert_eq!(
            ids(&svc("    security_opt: ['label=disable']\n")),
            ["security-opt"]
        );
        assert_eq!(
            ids(&svc("    security_opt: ['seccomp:Unconfined']\n")),
            ["unconfined"]
        );
        assert!(ids(&svc("    security_opt: ['no-new-privileges:true']\n")).is_empty());
    }

    #[test]
    fn files_outside_the_stack_are_refused() {
        for extra in [
            "    env_file: /etc/shadow\n",
            "    env_file: [.env, ../other/.env]\n",
            "    env_file: [{path: /root/.env}]\n",
            "    build: /\n",
            "    build: {context: ., dockerfile: /etc/passwd}\n",
            "    build: https://example.com/x.git\n",
            "    build: {context: ., network: host}\n",
        ] {
            assert_eq!(ids(&svc(extra)).len(), 1, "{extra}");
        }
        assert!(ids(&svc(
            "    env_file: .env\n    build: {context: ., args: {A: b}}\n"
        ))
        .is_empty());
        let top = |t: &str| ids(&format!("services:\n  web:\n    image: x:1\n{t}"));
        assert_eq!(top("secrets:\n  s: {file: /etc/shadow}\n"), ["host-file"]);
        assert_eq!(top("configs:\n  c: {file: ../x}\n"), ["host-file"]);
        assert_eq!(top("secrets:\n  s: {environment: HOME}\n"), ["host-file"]);
        assert!(top("secrets:\n  s: {file: ./secret.txt}\n").is_empty());
    }

    #[test]
    fn networks_and_other_deploy_keys_are_limited() {
        let top = |t: &str| ids(&format!("services:\n  web:\n    image: x:1\n{t}"));
        assert_eq!(
            top("networks:\n  n: {external: true, name: host}\n"),
            ["network"]
        );
        assert_eq!(top("networks:\n  n: {driver: host}\n"), ["network"]);
        assert!(top("networks:\n  n: {driver: bridge}\n").is_empty());
        assert_eq!(
            ids(&svc(
                "    deploy: {resources: {reservations: {devices: [{driver: nvidia}]}}}\n"
            )),
            ["deploy-key"]
        );
        assert_eq!(ids(&svc("    logging: {driver: syslog}\n")), ["logging"]);
        assert_eq!(ids(&svc("    ports: ['${IP}:80:80']\n")), ["port-address"]);
    }

    #[test]
    fn host_paths_lists_what_a_caller_can_resolve() {
        let doc = parse(&svc(
            "    volumes: ['./data:/d', 'named:/n', '/etc:/e']\n    env_file: .env\n",
        ))
        .unwrap();
        let p = host_paths(&doc, DIR);
        assert_eq!(p, ["/srv/apps/blog/data", "/srv/apps/blog/.env"]);
    }
}
