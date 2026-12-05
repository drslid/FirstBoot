//! Blocky: the configuration file, the HTTP API answers and the CSV query log.

use serde_json::Value;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockyConf {
    /// `host:port` of the HTTP API.
    pub http: String,
    pub denylists: Vec<(String, Vec<String>)>,
    pub allowlists: Vec<(String, Vec<String>)>,
    pub log_dir: Option<String>,
    pub log_type: Option<String>,
}

pub const DEFAULT_HTTP: &str = "127.0.0.1:4000";

pub fn parse_conf(yaml: &str) -> Option<BlockyConf> {
    let v: Value = serde_yaml_ng::from_str(yaml).ok()?;
    let http = match &v["ports"]["http"] {
        Value::String(s) => normalise_addr(s),
        Value::Number(n) => format!("127.0.0.1:{n}"),
        Value::Array(a) => a
            .first()
            .and_then(|x| x.as_str())
            .map(normalise_addr)
            .unwrap_or_else(|| DEFAULT_HTTP.into()),
        _ => DEFAULT_HTTP.into(),
    };
    let groups = |node: &Value| -> Vec<(String, Vec<String>)> {
        node.as_object()
            .map(|o| {
                o.iter()
                    .map(|(k, l)| {
                        let items = l
                            .as_array()
                            .map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default();
                        (k.clone(), items)
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    Some(BlockyConf {
        http,
        denylists: groups(&v["blocking"]["denylists"])
            .into_iter()
            .chain(groups(&v["blocking"]["blackLists"]))
            .collect(),
        allowlists: groups(&v["blocking"]["allowlists"])
            .into_iter()
            .chain(groups(&v["blocking"]["whiteLists"]))
            .collect(),
        log_dir: v["queryLog"]["target"].as_str().map(String::from),
        log_type: v["queryLog"]["type"].as_str().map(String::from),
    })
}

fn normalise_addr(s: &str) -> String {
    let s = s.trim();
    if let Some(p) = s.strip_prefix(':') {
        format!("127.0.0.1:{p}")
    } else if s.chars().all(|c| c.is_ascii_digit()) {
        format!("127.0.0.1:{s}")
    } else {
        s.to_string()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockStatus {
    pub enabled: bool,
    pub disabled_groups: Vec<String>,
    pub auto_enable_in: u64,
}

pub fn parse_status(body: &str) -> Option<BlockStatus> {
    let v: Value = serde_json::from_str(body).ok()?;
    Some(BlockStatus {
        enabled: v["enabled"].as_bool()?,
        disabled_groups: v["disabledGroups"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default(),
        auto_enable_in: v["autoEnableInSec"].as_u64().unwrap_or(0),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryAnswer {
    pub reason: String,
    pub response: String,
    pub kind: String,
    pub code: String,
}

pub fn parse_query(body: &str) -> Option<QueryAnswer> {
    let v: Value = serde_json::from_str(body).ok()?;
    Some(QueryAnswer {
        reason: v["reason"].as_str()?.to_string(),
        response: v["response"].as_str().unwrap_or("").to_string(),
        kind: v["responseType"].as_str().unwrap_or("").to_string(),
        code: v["returnCode"].as_str().unwrap_or("").to_string(),
    })
}

/// The group (and, when Blocky says which, the rule that matched) inside `BLOCKED (ads)` or `BLOCKED (ads: ads.example.net)`.
pub fn blocked_detail(reason: &str) -> Option<(&str, Option<&str>)> {
    let r = reason
        .strip_prefix("BLOCKED")?
        .trim()
        .strip_prefix('(')?
        .strip_suffix(')')?;
    match r.split_once(':') {
        Some((g, m)) if !g.trim().is_empty() => {
            Some((g.trim(), Some(m.trim()).filter(|m| !m.is_empty())))
        }
        _ if r.is_empty() => None,
        _ => Some((r.trim(), None)),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRow {
    pub time: String,
    pub client: String,
    pub client_name: String,
    pub reason: String,
    pub domain: String,
    pub answer: String,
    pub kind: String,
    pub qtype: String,
}

/// A line of Blocky's CSV query log (tab separated):
/// time, client IP, client name, duration (ms), reason, question, answer, return code, response type, question type.
pub fn parse_log_line(line: &str) -> Option<LogRow> {
    let f: Vec<&str> = line.split('\t').collect();
    if f.len() < 9 {
        return None;
    }
    Some(LogRow {
        time: f[0].into(),
        client: f[1].into(),
        client_name: f[2].into(),
        reason: f[4].into(),
        domain: f[5].trim_end_matches('.').into(),
        answer: f[6].into(),
        kind: f[8].into(),
        qtype: f.get(9).copied().unwrap_or("").into(),
    })
}

/// Adds or removes a domain in a one-domain-per-line list file. Returns the new text and whether it changed.
pub fn edit_list(text: &str, domain: &str, add: bool) -> (String, bool) {
    let mut lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let present = lines.iter().any(|l| l.trim().eq_ignore_ascii_case(domain));
    if add == present {
        return (text.to_string(), false);
    }
    if add {
        lines.push(domain);
    } else {
        lines.retain(|l| !l.trim().eq_ignore_ascii_case(domain));
    }
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    (out, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config() {
        let y = "ports:\n  dns: 10.44.0.1:53\n  http: 10.44.0.1:4000\nblocking:\n  denylists:\n    ads:\n      - https://example.org/hosts\n  allowlists:\n    ads:\n      - /etc/firstboot/blocky/allowlist.txt\nqueryLog:\n  type: csv-client\n  target: /var/log/blocky\n";
        let c = parse_conf(y).unwrap();
        assert_eq!(c.http, "10.44.0.1:4000");
        assert_eq!(c.denylists[0].0, "ads");
        assert_eq!(c.allowlists[0].1[0], "/etc/firstboot/blocky/allowlist.txt");
        assert_eq!(c.log_dir.as_deref(), Some("/var/log/blocky"));
        assert_eq!(
            parse_conf("ports:\n  http: 4000\n").unwrap().http,
            "127.0.0.1:4000"
        );
        assert_eq!(
            parse_conf("ports:\n  http: \":4001\"\n").unwrap().http,
            "127.0.0.1:4001"
        );
    }

    #[test]
    fn api_answers() {
        let s =
            parse_status(r#"{"enabled":false,"disabledGroups":["ads"],"autoEnableInSec":1700}"#)
                .unwrap();
        assert!(!s.enabled);
        assert_eq!(
            (s.disabled_groups, s.auto_enable_in),
            (vec!["ads".to_string()], 1700)
        );
        let q = parse_query(r#"{"reason":"BLOCKED (ads)","response":"0.0.0.0","responseType":"BLOCKED","returnCode":"NOERROR"}"#).unwrap();
        assert_eq!(blocked_detail(&q.reason), Some(("ads", None)));
        assert_eq!(
            blocked_detail("BLOCKED (ads: ads.example.net)"),
            Some(("ads", Some("ads.example.net")))
        );
        assert_eq!(blocked_detail("RESOLVED (1.1.1.1:53)"), None);
    }

    #[test]
    fn log_lines_and_lists() {
        let l = parse_log_line("2026-12-05 14:00:01\t10.44.0.2\tphone\t12\tRESOLVED (udp:1.1.1.1:53)\texample.com.\tA (93.184.216.34)\tNOERROR\tRESOLVED\tA").unwrap();
        assert_eq!(
            (l.client_name.as_str(), l.domain.as_str(), l.kind.as_str()),
            ("phone", "example.com", "RESOLVED")
        );
        assert!(parse_log_line("short\tline").is_none());
        let (t, ch) = edit_list("a.com\n", "b.com", true);
        assert_eq!((t.as_str(), ch), ("a.com\nb.com\n", true));
        assert!(!edit_list(&t, "B.com", true).1);
        assert_eq!(edit_list(&t, "a.com", false).0, "b.com\n");
        assert!(!edit_list(&t, "zzz.com", false).1);
    }
}
