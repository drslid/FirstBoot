//! The small catalogue of well-known apps `firstboot app deploy <id>` can start (plan, 8.4).
//! Each entry is a Compose file with the `x-firstboot` block, pinned to a tested tag; the digest is added at deploy.

use serde_json::{json, Value};

use crate::stack::{BackupDecl, Health, Public, Resources, XFirstboot};

pub struct App {
    pub id: &'static str,
    pub title: &'static str,
    pub about: &'static str,
    pub image: &'static str,
    /// The port the web interface listens on inside the container (0: not a web app).
    pub port: u16,
    /// Where the data lives inside the container.
    pub data: &'static str,
    pub memory: &'static str,
    /// Path the health check asks for.
    pub health_path: &'static str,
    /// The user id that owns the data folder in the container (None: leave as root).
    pub owner: Option<u32>,
    /// Environment keys that get a generated secret, written to `.env` and never printed.
    pub secrets: &'static [&'static str],
    pub env: &'static [(&'static str, &'static str)],
    /// Kept private (VPN only) unless a domain is given.
    pub private: bool,
    pub backup_pre: &'static str,
}

pub const CATALOGUE: &[App] = &[
    App {
        id: "uptime-kuma",
        title: "Uptime Kuma",
        about: "Checks that your sites and services are up and tells you when they are not",
        image: "louislam/uptime-kuma:1",
        port: 3001,
        data: "/app/data",
        memory: "256m",
        health_path: "/",
        owner: None,
        secrets: &[],
        env: &[],
        private: false,
        backup_pre: "",
    },
    App {
        id: "vaultwarden",
        title: "Vaultwarden",
        about: "A password manager server compatible with the Bitwarden apps",
        image: "vaultwarden/server:1.33.2",
        port: 80,
        data: "/data",
        memory: "128m",
        health_path: "/alive",
        owner: None,
        secrets: &[],
        env: &[("SIGNUPS_ALLOWED", "true")],
        private: false,
        backup_pre: "",
    },
    App {
        id: "n8n",
        title: "n8n",
        about: "Workflow automation",
        image: "n8nio/n8n:1.76.1",
        port: 5678,
        data: "/home/node/.n8n",
        memory: "512m",
        health_path: "/healthz",
        owner: Some(1000),
        secrets: &[],
        env: &[],
        private: true,
        backup_pre: "",
    },
    App {
        id: "forgejo",
        title: "Forgejo",
        about: "Your own Git hosting",
        image: "codeberg.org/forgejo/forgejo:11",
        port: 3000,
        data: "/data",
        memory: "512m",
        health_path: "/api/healthz",
        owner: None,
        secrets: &[],
        env: &[],
        private: false,
        backup_pre: "",
    },
    App {
        id: "static-site",
        title: "A static site",
        about: "An nginx that serves the files you put in /srv/apps/<name>/data/html",
        image: "nginx:1.27-alpine",
        port: 80,
        data: "/usr/share/nginx/html",
        memory: "64m",
        health_path: "/",
        owner: None,
        secrets: &[],
        env: &[],
        private: false,
        backup_pre: "",
    },
    App {
        id: "postgres",
        title: "PostgreSQL",
        about: "A database for your apps (VPN only; prefer SQLite inside the app on a 1 GB server)",
        image: "postgres:16-alpine",
        port: 0,
        data: "/var/lib/postgresql/data",
        memory: "256m",
        health_path: "",
        owner: None,
        secrets: &["POSTGRES_PASSWORD"],
        env: &[],
        private: true,
        backup_pre: "pg_dumpall -U postgres > /var/lib/postgresql/data/firstboot-dump.sql",
    },
];

pub fn find(id: &str) -> Option<&'static App> {
    CATALOGUE.iter().find(|a| a.id == id)
}

/// The Compose file and the `x-firstboot` block for a catalogue app.
pub fn stack_for(
    app: &App,
    domains: &[String],
    vpn_only: bool,
    host_port: u16,
) -> (Value, XFirstboot) {
    let mut svc = json!({
        "image": app.image,
        "volumes": [format!("./data:{}", app.data)],
    });
    if !app.env.is_empty() {
        svc["environment"] = Value::Object(
            app.env
                .iter()
                .map(|(k, v)| (k.to_string(), json!(v)))
                .collect(),
        );
    }
    if !app.secrets.is_empty() {
        svc["env_file"] = json!(".env");
    }
    let doc = json!({"services": {"app": svc}});
    let x = XFirstboot {
        public: (app.port != 0).then(|| Public {
            service: "app".into(),
            port: app.port,
            domains: domains.to_vec(),
            host_port: Some(host_port),
        }),
        vpn_only: vpn_only.then_some(true),
        resources: Resources {
            memory: Some(app.memory.into()),
            pids: None,
            cpus: None,
        },
        healthcheck: (!app.health_path.is_empty()).then(|| Health {
            path: app.health_path.into(),
            interval: "30s".into(),
        }),
        backup: Some(BackupDecl {
            paths: vec!["./data".into()],
            pre: app.backup_pre.into(),
        }),
        update: Some("notify".into()),
        ..XFirstboot::default()
    };
    (doc, x)
}

/// A single image with a port becomes a stack with one service.
pub fn stack_for_image(
    image: &str,
    port: Option<u16>,
    domains: &[String],
    vpn_only: bool,
    memory: Option<&str>,
    host_port: u16,
) -> (Value, XFirstboot) {
    let doc = json!({"services": {"app": {"image": image, "volumes": ["./data:/data"]}}});
    let x = XFirstboot {
        public: port.map(|p| Public {
            service: "app".into(),
            port: p,
            domains: domains.to_vec(),
            host_port: Some(host_port),
        }),
        vpn_only: vpn_only.then_some(true),
        resources: Resources {
            memory: memory.map(String::from),
            pids: None,
            cpus: None,
        },
        backup: Some(BackupDecl {
            paths: vec!["./data".into()],
            pre: String::new(),
        }),
        update: Some("notify".into()),
        ..XFirstboot::default()
    };
    (doc, x)
}

/// True for `ghcr.io/me/app:1.2`, `nginx`, `user/app:tag` (an image reference) and false for a path to a file.
pub fn looks_like_image(arg: &str) -> bool {
    !arg.contains(char::is_whitespace)
        && !arg.starts_with('.')
        && !arg.starts_with('/')
        && !arg.ends_with(".yml")
        && !arg.ends_with(".yaml")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_catalogue_has_the_apps_and_valid_stacks() {
        assert!(CATALOGUE.len() >= 5);
        assert!(find("uptime-kuma").is_some());
        for a in CATALOGUE {
            let (mut doc, x) = stack_for(a, &[], a.private, 18001);
            crate::stack::normalise(&mut doc, &x, "127.0.0.1");
            assert!(doc["services"]["app"]["mem_limit"].is_string(), "{}", a.id);
            assert!(
                crate::stack::analyse(&doc, "/srv/apps/x")
                    .iter()
                    .all(|f| f.level != crate::stack::Level::Refuse),
                "{}",
                a.id
            );
        }
    }

    #[test]
    fn image_or_file() {
        assert!(looks_like_image("ghcr.io/me/api:1.4.2"));
        assert!(looks_like_image("nginx"));
        assert!(!looks_like_image("./compose.yaml"));
        assert!(!looks_like_image("/srv/x/stack.yml"));
        assert!(!looks_like_image("docker-compose.yml"));
    }
}
