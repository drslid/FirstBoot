//! Memory per FirstBoot component, from `/proc/<pid>/smaps_rollup` (proportional set size).

use std::path::Path;

pub struct Component {
    pub id: &'static str,
    pub label: &'static str,
    /// Process names (`/proc/<pid>/comm`, 15 characters at most) that belong to it, matched as prefixes.
    pub comms: &'static [&'static str],
    /// Budget in MiB for `lite`, `standard`, `full` (plan, section 5).
    pub budget_mb: [u64; 3],
}

pub const COMPONENTS: &[Component] = &[
    Component {
        id: "panel",
        label: "Panel and MCP server",
        comms: &["firstboot-serve"],
        budget_mb: [20, 20, 20],
    },
    Component {
        id: "helper",
        label: "Privileged helper",
        comms: &["firstboot-helpe"],
        budget_mb: [8, 8, 8],
    },
    Component {
        id: "engine",
        label: "Container engine",
        comms: &["kiri", "dockerd", "containerd"],
        budget_mb: [30, 60, 120],
    },
    Component {
        id: "nginx",
        label: "Reverse proxy (nginx)",
        comms: &["nginx"],
        budget_mb: [12, 12, 16],
    },
    Component {
        id: "blocky",
        label: "DNS filter (Blocky)",
        comms: &["blocky"],
        budget_mb: [30, 60, 80],
    },
    Component {
        id: "crowdsec",
        label: "Defence (CrowdSec)",
        comms: &["crowdsec"],
        budget_mb: [80, 150, 200],
    },
    Component {
        id: "backup",
        label: "Backup job (restic, rclone)",
        comms: &["restic", "rclone"],
        budget_mb: [300, 300, 300],
    },
];

pub struct Proc {
    pub pid: u32,
    pub comm: String,
    pub pss_kb: u64,
}

/// `Pss:   1234 kB` from a smaps_rollup file, or the sum of every `Pss:` line of a smaps file.
pub fn parse_pss(text: &str) -> Option<u64> {
    let mut total = None;
    for l in text.lines() {
        if let Some(rest) = l.strip_prefix("Pss:") {
            if let Some(n) = rest
                .split_whitespace()
                .next()
                .and_then(|n| n.parse::<u64>().ok())
            {
                *total.get_or_insert(0) += n;
            }
        }
    }
    total
}

pub fn scan(proc_root: &Path) -> Vec<Proc> {
    let Ok(dir) = std::fs::read_dir(proc_root) else {
        return vec![];
    };
    let mut out = Vec::new();
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        let p = e.path();
        let Ok(comm) = std::fs::read_to_string(p.join("comm")) else {
            continue;
        };
        let pss = std::fs::read_to_string(p.join("smaps_rollup"))
            .ok()
            .and_then(|t| parse_pss(&t))
            .or_else(|| {
                std::fs::read_to_string(p.join("smaps"))
                    .ok()
                    .and_then(|t| parse_pss(&t))
            });
        if let Some(pss_kb) = pss {
            out.push(Proc {
                pid,
                comm: comm.trim().to_string(),
                pss_kb,
            });
        }
    }
    out
}

/// Total PSS in kB and number of processes of a component.
pub fn total(procs: &[Proc], c: &Component) -> (usize, u64) {
    let mut n = 0;
    let mut kb = 0;
    for p in procs {
        let own = c.comms.iter().any(|m| p.comm.starts_with(m));
        if own {
            n += 1;
            kb += p.pss_kb;
        }
    }
    (n, kb)
}

pub fn profile_index(profile: &str) -> usize {
    match profile {
        "lite" => 0,
        "full" => 2,
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pss_is_read_and_summed() {
        assert_eq!(
            parse_pss("Rss: 10 kB\nPss:                 123 kB\nPss_Anon: 5 kB\n"),
            Some(123)
        );
        assert_eq!(parse_pss("Pss: 1 kB\nPss: 2 kB\n"), Some(3));
        assert_eq!(parse_pss("nothing"), None);
    }

    #[test]
    fn a_fake_proc_tree_is_grouped_by_component() {
        let d = tempfile::tempdir().unwrap();
        for (pid, comm, pss) in [
            (10, "nginx", 4000),
            (11, "nginx", 3000),
            (12, "blocky", 40_000),
            (13, "bash", 1),
            (14, "crowdsec-firewa", 9000),
        ] {
            let p = d.path().join(pid.to_string());
            std::fs::create_dir(&p).unwrap();
            std::fs::write(p.join("comm"), format!("{comm}\n")).unwrap();
            std::fs::write(p.join("smaps_rollup"), format!("Pss: {pss} kB\n")).unwrap();
        }
        std::fs::create_dir(d.path().join("self")).unwrap();
        let procs = scan(d.path());
        assert_eq!(procs.len(), 5);
        let get = |id: &str| total(&procs, COMPONENTS.iter().find(|c| c.id == id).unwrap());
        assert_eq!(get("nginx"), (2, 7000));
        assert_eq!(get("blocky"), (1, 40_000));
        assert_eq!(get("crowdsec"), (1, 9000));
        assert_eq!(get("panel"), (0, 0));
    }
}
